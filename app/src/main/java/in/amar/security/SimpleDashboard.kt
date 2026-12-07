package `in`.amar.security

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku

private enum class Page { HOME, NOTIFY, POWER, DATA, SCAN, DNS }
@OptIn(ExperimentalMaterial3Api::class)
@Composable internal fun SimpleDashboard(refresh:Int,inventoryRefresh:Int){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    val scope=rememberCoroutineScope()
    var page by remember{mutableStateOf(Page.HOME)}
    var apps by remember{mutableStateOf<List<AppEntry>?>(null)}
    var status by remember{mutableStateOf(ShizukuState.UNKNOWN)}
    var scan by remember{mutableStateOf<SimpleScanResult?>(null)}
    var scanJob by remember{mutableStateOf<Job?>(null)}
    var progress by remember{mutableIntStateOf(0)}
    var setupError by remember{mutableStateOf(false)}
    var menu by remember{mutableStateOf(false)}
    var networkHistory by remember{mutableStateOf(false)}
    val ready=status==ShizukuState.READY
    LaunchedEffect(refresh){status=withContext(Dispatchers.IO){ShizukuSetup.state(c)}}
    LaunchedEffect(inventoryRefresh){
        withFrameNanos{}
        apps=withContext(Dispatchers.IO){
            val work=kotlin.coroutines.coroutineContext
            try{inventory(c){work.ensureActive()}}catch(e:CancellationException){throw e}catch(_:Exception){null}
        }
    }
    fun startScan(){
        val list=apps ?: return
        if(scanJob!=null)return
        page=Page.SCAN;scan=null;progress=0
        scanJob=scope.launch{
            try{scan=scanSimple(c,list,ready){done->withContext(Dispatchers.Main.immediate){progress=done}}}
            catch(e:CancellationException){throw e}
            catch(_:Exception){scan=SimpleScanResult(null,list.size,emptyList(),listOf("Scan unavailable"))}
            finally{scanJob=null}
        }
    }
    fun shizuku(){
        val ok=when(status){
            ShizukuState.MISSING->ShizukuSetup.download(c)
            ShizukuState.STOPPED,ShizukuState.READY->ShizukuSetup.open(c)
            ShizukuState.CONSENT->runCatching{Shizuku.requestPermission(101);true}.getOrDefault(false)
            else->ShizukuSetup.guide(c)
        }
        setupError=!ok
    }
    fun title(p:Page)=when(p){
        Page.HOME->"Amar Security"
        Page.NOTIFY->tr("Notifications","নোটিফিকেশন")
        Page.POWER->tr("Background apps","ব্যাকগ্রাউন্ড অ্যাপ")
        Page.DATA->tr("Background data","ব্যাকগ্রাউন্ড ডেটা")
        Page.SCAN->tr("Smart Security","স্মার্ট সিকিউরিটি")
        Page.DNS->"Private DNS"
    }
    BackHandler(page!=Page.HOME){page=Page.HOME}
    Scaffold(topBar={TopAppBar(title={Text(title(page))},navigationIcon={
        if(page!=Page.HOME)TextButton(onClick={page=Page.HOME}){Text("‹",style=MaterialTheme.typography.headlineSmall)}
    },actions={
        TextButton(onClick={menu=true}){Text(if(ready)"● Shizuku" else "○ Shizuku",color=if(ready)MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)}
        DropdownMenu(expanded=menu,onDismissRequest={menu=false}){
            DropdownMenuItem(text={Text(tr("Connect / manage","কানেক্ট / ম্যানেজ"))},onClick={menu=false;shizuku()})
            DropdownMenuItem(text={Text("English / বাংলা")},onClick={menu=false;ExperiencePreferences.setLanguage(c,if(bn)"en" else "bn");(c as? android.app.Activity)?.recreate()})
        }
    })}){padding->
        Box(Modifier.padding(padding).fillMaxSize().background(Brush.verticalGradient(listOf(MaterialTheme.colorScheme.surface,MaterialTheme.colorScheme.primaryContainer.copy(alpha=.28f))))){
            Column(Modifier.fillMaxSize().padding(horizontal=16.dp)){
                if(setupError)Text(tr("Shizuku setup unavailable","Shizuku সেটআপ পাওয়া যায়নি"),color=MaterialTheme.colorScheme.error)
                when(page){
                    Page.HOME->LazyColumn(verticalArrangement=Arrangement.spacedBy(12.dp),contentPadding=PaddingValues(vertical=12.dp)){
                        item{
                            ElevatedCard(onClick={page=Page.SCAN;if(scanJob==null&&scan==null)startScan()},modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(32.dp)){
                                Column(Modifier.fillMaxWidth().padding(22.dp),horizontalAlignment=Alignment.CenterHorizontally,verticalArrangement=Arrangement.spacedBy(10.dp)){
                                    Box(Modifier.size(138.dp),contentAlignment=Alignment.Center){
                                        CircularProgressIndicator(progress={(scan?.score?:0)/100f},modifier=Modifier.fillMaxSize(),strokeWidth=10.dp,trackColor=MaterialTheme.colorScheme.surfaceContainerHighest)
                                        Text(scan?.score?.let{"$it/100"}?:"—/100",style=MaterialTheme.typography.headlineMedium)
                                    }
                                    Text(title(Page.SCAN),style=MaterialTheme.typography.titleLarge)
                                    Text(tr("Tap to scan · observed risks only","স্ক্যান করতে ট্যাপ করুন · পর্যবেক্ষিত ঝুঁকি"),style=MaterialTheme.typography.bodySmall)
                                    if(apps==null||scanJob!=null)LinearProgressIndicator(Modifier.fillMaxWidth())
                                }
                            }
                        }
                        item{SimpleTile(title(Page.NOTIFY),tr("Select apps · On / Off","অ্যাপ বাছুন · On / Off")){page=Page.NOTIFY}}
                        item{SimpleTile(title(Page.POWER),tr("Restrict · Smart · Always allow","Restrict · Smart · Always allow")){page=Page.POWER}}
                        item{SimpleTile(title(Page.DATA),tr("Metered background data","মিটারড ব্যাকগ্রাউন্ড ডেটা")){page=Page.DATA}}
                        item{ElevatedCard(onClick={page=Page.DNS},modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(32.dp)){
                            Row(Modifier.padding(16.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(12.dp)){
                                Surface(shape=CircleShape,color=MaterialTheme.colorScheme.primaryContainer){Box(Modifier.size(64.dp),contentAlignment=Alignment.Center){Text("DNS",style=MaterialTheme.typography.titleMedium)}}
                                Column(Modifier.weight(1f)){Text(tr("Private DNS","প্রাইভেট DNS"),style=MaterialTheme.typography.titleMedium);Text(tr("Ad block · Family · Security","বিজ্ঞাপন · ফ্যামিলি · সিকিউরিটি"),style=MaterialTheme.typography.bodySmall)}
                                Text("›")
                            }
                        }}
                    }
                    Page.NOTIFY,Page.POWER,Page.DATA->SimpleControlList(page==Page.NOTIFY,if(page==Page.DATA)1 else 0,apps,ready,refresh){shizuku()}
                    Page.DNS->LazyColumn(contentPadding=PaddingValues(vertical=12.dp)){item{SimpleDnsWheel(ready,refresh)}}
                    Page.SCAN->LazyColumn(verticalArrangement=Arrangement.spacedBy(10.dp),contentPadding=PaddingValues(vertical=12.dp)){
                        item{
                            Text(scan?.score?.let{"$it/100"}?:tr("Not scored yet","স্কোর এখনও নেই"),style=MaterialTheme.typography.displaySmall)
                            Text(tr("Evidence-based review score, not antivirus certification.","প্রমাণ-ভিত্তিক রিভিউ স্কোর, অ্যান্টিভাইরাস সার্টিফিকেশন নয়।"),style=MaterialTheme.typography.bodySmall)
                            Button(enabled=apps!=null&&scanJob==null,onClick={startScan()},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Scan now","এখন স্ক্যান করুন"))}
                            if(scanJob!=null){LinearProgressIndicator(Modifier.fillMaxWidth());Text("$progress / ${apps?.size?:0}");TextButton(onClick={scanJob?.cancel()}){Text(tr("Cancel","বাতিল"))}}
                        }
                        scan?.let{r->
                            item{Text(tr("Reviewed ${r.checked} visible apps","দেখা গেছে এমন ${r.checked}টি অ্যাপ যাচাই"),style=MaterialTheme.typography.titleMedium)
                                if(r.findings.isEmpty())Text(tr("No flagged findings in available checks; unobserved risks remain unknown.","উপলব্ধ পরীক্ষায় সতর্কতা নেই; অদেখা ঝুঁকি অজানা।"))}
                            items(r.findings,key={it.key}){f->
                                OutlinedCard(Modifier.fillMaxWidth()){
                                    Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
                                        Text(f.label,color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.titleSmall)
                                        Text(f.detail,style=MaterialTheme.typography.bodySmall)
                                        f.app?.let{a->
                                            TextButton(onClick={openAppSettings(c,a,false)}){Text(tr("Review app","অ্যাপ যাচাই"))}
                                            TextButton(onClick={scope.launch{openVirusTotalReport(c,a)}}){Text("VirusTotal · SHA-256")}
                                        }
                                    }
                                }
                            }
                            item{Text(tr("Coverage limits","পরীক্ষার সীমা"),style=MaterialTheme.typography.titleMedium);r.limits.forEach{Text("• "+it,style=MaterialTheme.typography.bodySmall)}}
                        }
                        item{SimpleScanSchedule()}
                        if(networkHistory)item{SimpleNetworkReview(apps)}
                        item{
                            OutlinedCard(Modifier.fillMaxWidth()){
                                Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                                    Text(tr("Network security tracking","নেটওয়ার্ক সিকিউরিটি ট্র্যাকিং"),style=MaterialTheme.typography.titleMedium)
                                    Text(tr("Device-wide live endpoint tracking is not enabled until a non-disruptive VPN forwarding engine is qualified. Private DNS does not identify all app connections.","নিরাপদ VPN forwarding যাচাই না হওয়া পর্যন্ত পুরো ফোনের live endpoint tracking চালু নয়। Private DNS সব অ্যাপের কানেকশন শনাক্ত করে না।"),style=MaterialTheme.typography.bodySmall)
                                    Button(onClick={networkHistory=!networkHistory},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Network usage review","নেটওয়ার্ক ব্যবহার যাচাই"))}
                                    TextButton(onClick={runCatching{c.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))}}){Text(tr("Grant Usage Access","Usage Access দিন"))}
                                    TextButton(onClick={runCatching{c.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))}}){Text(tr("Grant notification count access","নোটিফিকেশন গণনার অনুমতি দিন"))}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
@Composable private fun SimpleTile(title:String,subtitle:String,open:()->Unit){
    ElevatedCard(onClick=open,modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
        Row(Modifier.padding(20.dp),verticalAlignment=Alignment.CenterVertically){
            Column(Modifier.weight(1f)){Text(title,style=MaterialTheme.typography.titleLarge);Spacer(Modifier.height(4.dp));Text(subtitle,style=MaterialTheme.typography.bodySmall)}
            Text("›",style=MaterialTheme.typography.headlineSmall)
        }
    }
}
