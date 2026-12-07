package `in`.amar.security

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.graphics.graphicsLayer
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
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku

private enum class Page { HOME, NOTIFY, POWER, DATA, SCAN, DNS, NETWORK, SCHEDULE, VIRUSTOTAL, WIPE, ALERTS, TRUSTED }
@OptIn(ExperimentalMaterial3Api::class)
@Composable internal fun SimpleDashboard(refresh:Int,inventoryRefresh:Int,openRevision:Int,networkOpenRevision:Int=0,wipeOpenRevision:Int=0,alertOpenRevision:Int=0,alertId:String?=null,scanOpenRevision:Int=0){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    val scope=rememberCoroutineScope()
    val access=rememberAccessState(refresh)
    val dbStatus by OfflineIocDatabase.status.collectAsState()
    var page by remember{mutableStateOf(if(networkOpenRevision>0)Page.NETWORK else Page.HOME)}
    LaunchedEffect(networkOpenRevision){if(networkOpenRevision>0)page=Page.NETWORK}
    LaunchedEffect(wipeOpenRevision){if(wipeOpenRevision>0)page=Page.WIPE}
    LaunchedEffect(alertOpenRevision){if(alertOpenRevision>0)page=Page.ALERTS}
    LaunchedEffect(scanOpenRevision){if(scanOpenRevision>0)page=Page.SCAN}
    LaunchedEffect(Unit){withContext(Dispatchers.IO){FreeSpaceWipeService.recover(c)}}
    var apps by remember{mutableStateOf<List<AppEntry>?>(null)}
    var status by remember{mutableStateOf(ShizukuState.UNKNOWN)}
    val scanSession by ForegroundScanState.state.collectAsState()
    val trustRevision by TrustedFindings.revision.collectAsState()
    val report by FullScanReport.state.collectAsState()
    val targeted by TargetedScanQueue.state.collectAsState()
    val scan=remember(report,scanSession.result,trustRevision,apps){(report?.result(apps.orEmpty())?:scanSession.result)?.let{r->r.copy(findings=r.findings.filterNot{TrustedFindings.suppresses(c,it)})}}
    val scanning=scanSession.running
    val progress=scanSession.done
    val scanTotal=scanSession.total
    var loading by remember{mutableStateOf(true)}
    var inventoryMessage by remember{mutableStateOf("")}
    val scanMessage=if(scanSession.phase in setOf("failed","canceled","partial"))scanPhaseText(scanSession.phase,bn)else inventoryMessage
    var setupError by remember{mutableStateOf(false)}
    var menu by remember{mutableStateOf(false)}
    var alertSettings by remember{mutableStateOf(false)}
    val ready=status==ShizukuState.READY
    LaunchedEffect(refresh){status=withContext(Dispatchers.IO){ShizukuSetup.state(c)}}
    val scanPermission=androidx.activity.compose.rememberLauncherForActivityResult(androidx.activity.result.contract.ActivityResultContracts.RequestPermission()){
        ForegroundScanState.start(c)
    }
    fun startScan(list:List<AppEntry> = apps.orEmpty(),openResults:Boolean=true){
        if(openResults){page=Page.SCAN;IocUpdates.appOpened(c.applicationContext)}
        if(scanning||list.isEmpty())return
        inventoryMessage=""
        if(openResults&&android.os.Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
            scanPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        else ForegroundScanState.start(c)
    }
    LaunchedEffect(Unit){withContext(Dispatchers.IO){FullScanReport.load(c);SimpleSchedule.ensureDefault(c);SmartScanEvents.register(c);DownloadScan.register(c)}}
    LaunchedEffect(inventoryRefresh,openRevision){
        if(openRevision<=0)return@LaunchedEffect
        loading=true
        try{
            withFrameNanos{}
            val fresh=withContext(Dispatchers.IO){
                val work=kotlin.coroutines.coroutineContext
                try{FullScanReport.load(c);SimpleSchedule.ensureDefault(c);TargetedScanQueue.reconcile(c);SimpleSchedule.requestPending(c);DownloadScan.requestCheck(c);inventory(c){work.ensureActive()}}catch(e:CancellationException){throw e}catch(_:Exception){null}
            }
            apps=fresh
            // Reopening the app never cancels or restarts an active scan.
            if(!fresh.isNullOrEmpty()&&SimpleSchedule.first(c))startScan(fresh,false)
            else if(fresh.isNullOrEmpty())inventoryMessage=tr("App inventory unavailable","অ্যাপের তালিকা পাওয়া যায়নি")
        }finally{loading=false}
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
        Page.NETWORK->tr("Network security","নেটওয়ার্ক সিকিউরিটি")
        Page.SCHEDULE->tr("Smart Run","স্মার্ট রান")
        Page.VIRUSTOTAL->"VirusTotal"
        Page.WIPE->tr("Permanent Delete","পার্মানেন্ট ডিলিট")
        Page.ALERTS->tr("Security alerts","সিকিউরিটি সতর্কতা")
        Page.TRUSTED->tr("Trusted apps","বিশ্বস্ত অ্যাপ")
    }
    val duration=motionDuration(220)
    val pageMotion=remember(page){Animatable(if(duration>0)0f else 1f)}
    LaunchedEffect(page,duration){pageMotion.animateTo(1f,tween(duration,easing=FastOutSlowInEasing))}
    val scoreMotion=animateFloatAsState((scan?.score?:0)/100f,tween(motionDuration(420),easing=FastOutSlowInEasing),label="securityScore")
    BackHandler(page!=Page.HOME){page=Page.HOME}
    if(alertSettings)AlertDialog(onDismissRequest={alertSettings=false},title={Text(tr("Threat alert settings","থ্রেট সতর্কতা সেটিংস"))},text={CriticalAlertSettings()},confirmButton={MotionTextButton(onClick={alertSettings=false}){Text(tr("Close","বন্ধ করুন"))}})
    Scaffold(topBar={TopAppBar(title={Text(title(page))},navigationIcon={
        if(page!=Page.HOME)MotionTextButton(onClick={page=Page.HOME}){Text("‹",style=MaterialTheme.typography.headlineSmall)}
    },actions={
        MotionTextButton(onClick={menu=true}){Text(if(ready)"● Shizuku" else "○ Shizuku",color=if(ready)MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)}
        DropdownMenu(expanded=menu,onDismissRequest={menu=false}){
            DropdownMenuItem(text={Text(tr("Connect / manage","কানেক্ট / ম্যানেজ"))},onClick={menu=false;shizuku()})
            DropdownMenuItem(text={Text(tr("Threat alert settings","থ্রেট সতর্কতা সেটিংস"))},onClick={menu=false;alertSettings=true})
            DropdownMenuItem(text={Text("English / বাংলা")},onClick={menu=false;ExperiencePreferences.setLanguage(c,if(bn)"en" else "bn");(c as? android.app.Activity)?.recreate()})
        }
    })}){padding->
        Box(Modifier.padding(padding).fillMaxSize().background(Brush.verticalGradient(listOf(MaterialTheme.colorScheme.surface,MaterialTheme.colorScheme.primaryContainer.copy(alpha=.28f))))){
            GlassBackdrop()
            Column(Modifier.fillMaxSize().padding(horizontal=16.dp).graphicsLayer{
                val p=pageMotion.value
                alpha=.88f+.12f*p;translationY=(1f-p)*8.dp.toPx()
            }){
                if(setupError)Text(tr("Shizuku setup unavailable","Shizuku সেটআপ পাওয়া যায়নি"),color=MaterialTheme.colorScheme.error)
                when(page){
                    Page.HOME->LazyColumn(verticalArrangement=Arrangement.spacedBy(12.dp),contentPadding=PaddingValues(vertical=12.dp)){
                        item{
                            MotionCard(onClick={page=Page.SCAN},modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(32.dp)){
                                Column(Modifier.fillMaxWidth().padding(22.dp),horizontalAlignment=Alignment.CenterHorizontally,verticalArrangement=Arrangement.spacedBy(10.dp)){
                                    Box(Modifier.size(138.dp),contentAlignment=Alignment.Center){
                                        if((loading||scanning)&&duration>0)CircularProgressIndicator(modifier=Modifier.fillMaxSize(),strokeWidth=10.dp,trackColor=MaterialTheme.colorScheme.surfaceContainerHighest)
                                        else CircularProgressIndicator(progress={scoreMotion.value},modifier=Modifier.fillMaxSize(),strokeWidth=10.dp,trackColor=MaterialTheme.colorScheme.surfaceContainerHighest)
                                        Text(scan?.score?.let{"$it/100"}?:"—/100",style=MaterialTheme.typography.headlineMedium)
                                    }
                                    Text(title(Page.SCAN),style=MaterialTheme.typography.titleLarge)
                                    Text(when{
                                        loading->tr("Preparing automatic scan…","অটোমেটিক স্ক্যান প্রস্তুত হচ্ছে…")
                                        scanning->scanPhaseText(scanSession.phase,bn)+" · $progress / $scanTotal"
                                        scanMessage.isNotBlank()->scanMessage
                                        scan!=null->tr("Review scan results","স্ক্যানের ফলাফল দেখুন")
                                        else->tr("Tap to scan","স্ক্যান করতে ট্যাপ করুন")
                                    },style=MaterialTheme.typography.bodySmall)
                                    if(loading||scanning)LinearProgressIndicator(Modifier.fillMaxWidth())
                                }
                            }
                        }
                        item{
                            val compact=androidx.compose.ui.platform.LocalConfiguration.current.screenWidthDp<340||androidx.compose.ui.platform.LocalDensity.current.fontScale>1.25f
                            val tiles=listOf(
                                Triple(Page.NOTIFY,tr("Notification Control","নোটিফিকেশন কন্ট্রোল"),tr("Select · On / Off","বাছুন · On / Off")),
                                Triple(Page.POWER,tr("Background Apps","ব্যাকগ্রাউন্ড অ্যাপ"),tr("Disable · Smart · Allow","বন্ধ · স্মার্ট · অনুমতি")),
                                Triple(Page.DATA,tr("Mobile Data","মোবাইল ডেটা"),tr("Background data","ব্যাকগ্রাউন্ড ডেটা")),
                                Triple(Page.NETWORK,tr("Network Tracking","নেটওয়ার্ক ট্র্যাকিং"),tr("Usage review","ব্যবহার যাচাই"))
                            )
                            Column(verticalArrangement=Arrangement.spacedBy(10.dp)){
                                if(compact)tiles.forEach{(p,t,s)->SimpleTile(t,s){page=p}}
                                else tiles.chunked(2).forEach{group->
                                    Row(horizontalArrangement=Arrangement.spacedBy(10.dp)){
                                        group.forEach{(p,t,s)->Box(Modifier.weight(1f)){SimpleTile(t,s){page=p}}}
                                    }
                                }
                            }
                        }
                        item{MotionCard(onClick={page=Page.DNS},modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(32.dp)){
                            Row(Modifier.padding(16.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(12.dp)){
                                Surface(shape=CircleShape,color=MaterialTheme.colorScheme.primaryContainer){Box(Modifier.size(64.dp),contentAlignment=Alignment.Center){Text("DNS",style=MaterialTheme.typography.titleMedium)}}
                                Column(Modifier.weight(1f)){Text(tr("Private DNS","প্রাইভেট DNS"),style=MaterialTheme.typography.titleMedium);Text(tr("Ad block · Family · Security","বিজ্ঞাপন · ফ্যামিলি · সিকিউরিটি"),style=MaterialTheme.typography.bodySmall)}
                                Text("›")
                            }
                        }}
                        item{
                            MotionCard(onClick={page=Page.WIPE},modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
                                Column(Modifier.fillMaxWidth().padding(18.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                                    Text(title(Page.WIPE),style=MaterialTheme.typography.titleLarge,color=MaterialTheme.colorScheme.error)
                                    Text(tr("Reduce recovery of previously deleted data","আগে মোছা ডেটা পুনরুদ্ধারের সম্ভাবনা কমান"))
                                    Text(tr("Existing files are not targeted","বর্তমান ফাইল লক্ষ্য করা হয় না"),style=MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                        item{SimpleTile(title(Page.TRUSTED),tr("User-marked non-threat findings","নিজে চিহ্নিত নন-থ্রেট ফলাফল")){page=Page.TRUSTED}}
                        item{SimpleTile(title(Page.ALERTS),tr("Threats and security review history","থ্রেট ও সিকিউরিটি সতর্কতার ইতিহাস")){page=Page.ALERTS}}
                        item{SimpleTile(title(Page.SCHEDULE),tr("Automatic security checks","অটোমেটিক সিকিউরিটি স্ক্যান")){page=Page.SCHEDULE}}
                    }
                    Page.NETWORK->LazyColumn(verticalArrangement=Arrangement.spacedBy(12.dp),contentPadding=PaddingValues(vertical=12.dp)){
                        item{
                            Text(tr("Choose how to monitor or connect","মনিটরিং বা কানেকশন পদ্ধতি বাছুন"),style=MaterialTheme.typography.bodyMedium)
                            if(access?.usage==false)MotionTextButton(onClick={runCatching{c.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))}}){Text(tr("Grant Usage Access","Usage Access দিন"))}
                            else if(access?.usage==true)Text(tr("✓ Usage Access granted","✓ Usage Access দেওয়া আছে"),style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.primary)
                            NetworkModesPanel(apps,refresh,access?.usage==true)
                        }
                    }
                    Page.SCHEDULE->LazyColumn(contentPadding=PaddingValues(vertical=12.dp)){item{SimpleScanSchedule(refresh)}}
                    Page.VIRUSTOTAL->VirusTotalReview(apps)
                    Page.WIPE->FreeSpaceWipePanel()
                    Page.ALERTS->SecurityAlertsPanel(alertId,apps,{page=Page.NETWORK},{page=Page.SCAN;if(!scanning)startScan()},{page=Page.TRUSTED})
                    Page.TRUSTED->TrustedAppsPanel(apps,{page=Page.SCAN;if(!scanning)startScan()})
                    Page.NOTIFY,Page.POWER,Page.DATA->SimpleControlList(page==Page.NOTIFY,if(page==Page.DATA)1 else 0,apps,ready,refresh){shizuku()}
                    Page.DNS->LazyColumn(contentPadding=PaddingValues(vertical=12.dp)){item{SimpleDnsWheel(ready,refresh)}}
                    Page.SCAN->LazyColumn(verticalArrangement=Arrangement.spacedBy(10.dp),contentPadding=PaddingValues(vertical=12.dp)){
                        item{
                            Text(scan?.score?.let{"$it/100"}?:tr("Not scored yet","স্কোর এখনও নেই"),style=MaterialTheme.typography.displaySmall)
                            Text(tr("Evidence-based score includes acknowledged evidence; marking does not certify safety.","প্রমাণ-ভিত্তিক স্কোরে স্বীকৃত তথ্যও থাকে; চিহ্নিত করলে নিরাপত্তা নিশ্চিত হয় না।"),style=MaterialTheme.typography.bodySmall)
                            scan?.let{r->
                                if(r.total>0){
                                    Text(tr("Identity checks: ","পরিচয় যাচাই: ")+"${r.checked}/${r.total}",style=MaterialTheme.typography.bodySmall)
                                    Text("SHA-256: ${r.hashComplete}/${r.total} · YARA-X: ${r.patternComplete}/${r.total}",style=MaterialTheme.typography.bodySmall)
                                    if(!r.fullyCovered)Text(tr("Partial APK coverage · unchecked apps remain unknown","আংশিক APK যাচাই · অবশিষ্ট অ্যাপের অবস্থা অজানা"),color=MaterialTheme.colorScheme.primary,style=MaterialTheme.typography.labelMedium)
                                }else Text(tr("Older report · detailed APK coverage unavailable","পুরোনো রিপোর্ট · বিস্তারিত APK যাচাই অনুপলব্ধ"),style=MaterialTheme.typography.bodySmall)
                            }
                            MotionTextButton(onClick={page=Page.TRUSTED}){Text(tr("Trusted apps / non-threats","বিশ্বস্ত অ্যাপ / নন-থ্রেট"))}
                            MotionButton(enabled=!loading&&!apps.isNullOrEmpty()&&!scanning,onClick={startScan()},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Full scan now","এখন ফুল স্ক্যান করুন"))}
                            if(scanning){LinearProgressIndicator(Modifier.fillMaxWidth());Text(scanPhaseText(scanSession.phase,bn)+" · $progress / $scanTotal");if(!scanSession.scheduled)MotionTextButton(onClick={ForegroundScanState.cancel(c)}){Text(tr("Cancel","বাতিল"))}}
                        }
                        item{
                            report?.let{Text(tr("Last full scan: ","শেষ ফুল স্ক্যান: ")+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(it.time)),style=MaterialTheme.typography.bodySmall)}
                            val days=SimpleSchedule.mode(c)
                            Text(if(days=="off")tr("Automatic full scan: off","অটোমেটিক ফুল স্ক্যান বন্ধ")else tr("Automatic full scan: every $days days","অটোমেটিক ফুল স্ক্যান: $days দিন অন্তর"),style=MaterialTheme.typography.bodySmall)
                            MotionTextButton(onClick={page=Page.SCHEDULE}){Text(tr("Scan schedule","স্ক্যান সময়সূচি"))}
                            Text(tr("Targeted app scans pending: ","নির্দিষ্ট অ্যাপ স্ক্যান বাকি: ")+targeted.pending,style=MaterialTheme.typography.bodySmall)
                            if(targeted.lastPackage.isNotBlank())Text(tr("Last targeted: ","শেষ নির্দিষ্ট স্ক্যান: ")+targeted.lastPackage+" · "+targeted.coverage,style=MaterialTheme.typography.bodySmall)
                        }
                        if(scanMessage.isNotBlank())item{Text(scanMessage)}
                        scan?.let{r->
                            item{Text(tr("Reviewed ${r.checked} visible apps","দেখা গেছে এমন ${r.checked}টি অ্যাপ যাচাই"),style=MaterialTheme.typography.titleMedium)
                                if(r.findings.isEmpty())Text(tr("No flagged findings in available checks; unobserved risks remain unknown.","উপলব্ধ পরীক্ষায় সতর্কতা নেই; অদেখা ঝুঁকি অজানা।"))}
                            for((category,group) in r.findings.groupBy{it.category}){
                                item(key="category:"+category){Text(when(category){
                                    SystemThreatPolicy.SYSTEM_MATCH->tr("System app — threat evidence","সিস্টেম অ্যাপ — থ্রেটের প্রমাণ")
                                    SystemThreatPolicy.ADMIN_REVIEW->tr("Device Admin — review","Device Admin — যাচাই করুন")
                                    "Suspicious activity"->tr("Suspicious activity · review","সন্দেহজনক কার্যকলাপ · যাচাই")
                                    "Background activity"->tr("Background activity","ব্যাকগ্রাউন্ড কার্যকলাপ")
                                    "Battery drain"->tr("Battery drain","ব্যাটারি খরচ")
                                    "Background data"->tr("Background data","ব্যাকগ্রাউন্ড ডেটা")
                                    "Notifications"->tr("Excessive notifications","অতিরিক্ত নোটিফিকেশন")
                                    else->tr("Security review","সিকিউরিটি যাচাই")
                                },style=MaterialTheme.typography.titleMedium)}
                                items(group,key={it.key}){f->
                                OutlinedCard(Modifier.fillMaxWidth()){
                                    Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
                                        Text(f.label,color=if(f.category in setOf("Security","Suspicious activity",SystemThreatPolicy.SYSTEM_MATCH))MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,style=MaterialTheme.typography.titleSmall)
                                        Text(f.detail,style=MaterialTheme.typography.bodySmall)
                                        f.app?.let{a->
                                            FindingActions(f,a,bn,onNetwork={page=Page.NETWORK})
                                        }
                                    }
                                }
                            }
                            }
                            item{
                                Text(tr("Coverage limits","পরীক্ষার সীমা"),style=MaterialTheme.typography.titleMedium)
                                r.limits.forEach{Text("• "+it,style=MaterialTheme.typography.bodySmall)}
                                Text(tr("Offline threat database","অফলাইন থ্রেট ডেটাবেস"),style=MaterialTheme.typography.titleMedium)
                                Text(if(dbStatus.running)tr("Checking all 3 sources…","তিনটি উৎস পরীক্ষা হচ্ছে…") else if(dbStatus.checked==0L)tr("Bundled snapshot; online check not completed","সংরক্ষিত ডেটাবেস; অনলাইন পরীক্ষা হয়নি") else tr("Last check: ","শেষ পরীক্ষা: ")+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(dbStatus.checked))+" · "+dbStatus.updated+" updated · "+dbStatus.unavailable+" unavailable",style=MaterialTheme.typography.bodySmall)
                                if(dbStatus.count>0)Text(dbStatus.count.toString()+" SHA-256 indicators")
                                if(dbStatus.dailyRegistered==false)Text(tr("Daily background database update could not be scheduled; app-open checks remain active.","দৈনিক ব্যাকগ্রাউন্ড ডেটাবেস আপডেট চালু হয়নি; অ্যাপ খোলার সময় পরীক্ষা চলবে।"),color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.bodySmall)
                                if(dbStatus.unavailable>0)Text(tr("Some sources were unavailable; retaining the last valid local data.","কিছু উৎস পাওয়া যায়নি; আগের বৈধ স্থানীয় ডেটা ব্যবহার হচ্ছে।"),style=MaterialTheme.typography.bodySmall)
                                var showLicenses by remember{mutableStateOf(false)}
                                MotionTextButton(onClick={showLicenses=!showLicenses}){Text(tr("Database sources & licenses","ডেটাবেস উৎস ও লাইসেন্স"))}
                                if(showLicenses){
                                    var notice by remember{mutableStateOf("")}
                                    LaunchedEffect(Unit){notice=withContext(Dispatchers.IO){runCatching{c.assets.open("offline-ioc/NOTICE.txt").bufferedReader().use{it.readText()}}.getOrDefault("Unavailable")}}
                                    Text(notice,style=MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                        item{
                            DownloadScanPanel()
                            SimpleTile("VirusTotal",tr("Review all installed APK reports","সব ইনস্টল করা APK-এর রিপোর্ট যাচাই")){page=Page.VIRUSTOTAL}
                            if(access?.usage==false)MotionTextButton(onClick={runCatching{c.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))}}){Text(tr("Grant Usage Access","Usage Access দিন"))}
                            else if(access?.usage==true)Text(tr("✓ Usage Access granted","✓ Usage Access দেওয়া আছে"),style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.primary)
                            if(access?.listener==false)MotionTextButton(onClick={runCatching{c.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))}}){Text(tr("Grant notification count access","নোটিফিকেশন গণনার অনুমতি দিন"))}
                            else if(access?.listener==true)Text(tr("✓ Notification access granted","✓ নোটিফিকেশন অ্যাক্সেস দেওয়া আছে"),style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }
        }
    }
}
@Composable private fun SimpleTile(title:String,subtitle:String,open:()->Unit){
    MotionCard(onClick=open,modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
        Column(Modifier.fillMaxWidth().heightIn(min=106.dp).padding(15.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
            Text(title,style=MaterialTheme.typography.titleMedium)
            Text(subtitle,style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
