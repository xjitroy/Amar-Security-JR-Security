package `in`.amar.security
import android.os.Bundle
import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.res.painterResource
import androidx.compose.foundation.Image
import androidx.compose.ui.unit.sp
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.font.FontWeight
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku

class MainActivity: ComponentActivity() {
    override fun attachBaseContext(newBase:Context) { super.attachBaseContext(ExperiencePreferences.localizedContext(newBase)) }
    private var revision by mutableIntStateOf(0)
    private var inventoryRevision by mutableIntStateOf(0)
    private var openRevision by mutableIntStateOf(0)
    private var networkOpenRevision by mutableIntStateOf(0)
    private var wipeOpenRevision by mutableIntStateOf(0)
    private var scanOpenRevision by mutableIntStateOf(0)
    private var alertOpenRevision by mutableIntStateOf(0)
    private var alertId by mutableStateOf<String?>(null)
    private fun receiveAlert(intent:Intent){
        val id=intent.getStringExtra("security_alert_id")?.takeIf{it.matches(Regex("[a-f0-9]{64}"))}?:return
        alertId=id;alertOpenRevision++
    }
    private val binderReceived=Shizuku.OnBinderReceivedListener { runOnUiThread { revision++ } }
    private val binderDead=Shizuku.OnBinderDeadListener { runOnUiThread { revision++ } }
    private val permissionResult=Shizuku.OnRequestPermissionResultListener { _,_ -> runOnUiThread { revision++ } }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if(intent.getBooleanExtra("open_network_review",false))networkOpenRevision++
        if(intent.getBooleanExtra("open_free_space_wipe",false))wipeOpenRevision++
        if(intent.getBooleanExtra("open_smart_scan",false))scanOpenRevision++
        receiveAlert(intent)
        Shizuku.addBinderReceivedListenerSticky(binderReceived)
        Shizuku.addBinderDeadListener(binderDead)
        Shizuku.addRequestPermissionResultListener(permissionResult)
        setContent {
            var theme by remember { mutableStateOf(ExperiencePreferences.theme(this@MainActivity)) }
            SecurityTheme(if(theme=="system")"dynamic" else theme) {
                QuickEntrance {
                    SimpleDashboard(revision,inventoryRevision,openRevision,networkOpenRevision,wipeOpenRevision,alertOpenRevision,alertId,scanOpenRevision)
                }
            }
        }
    }
    override fun onNewIntent(intent:Intent){
        super.onNewIntent(intent)
        setIntent(intent)
        if(intent.getBooleanExtra("open_network_review",false))networkOpenRevision++
        if(intent.getBooleanExtra("open_free_space_wipe",false))wipeOpenRevision++
        if(intent.getBooleanExtra("open_smart_scan",false))scanOpenRevision++
        receiveAlert(intent)
    }
    override fun onStart(){super.onStart();openRevision++;IocUpdates.appOpened(applicationContext)}
    override fun onResume() { super.onResume(); revision++; inventoryRevision++ }
    override fun onDestroy() {
        Shizuku.removeBinderReceivedListener(binderReceived)
        Shizuku.removeBinderDeadListener(binderDead)
        Shizuku.removeRequestPermissionResultListener(permissionResult)
        super.onDestroy()
    }
    private fun connection(): String = runCatching {
        if(!Shizuku.pingBinder()) "Shizuku not connected"
        else if(Shizuku.checkSelfPermission()!=PackageManager.PERMISSION_GRANTED) "Shizuku authorization required"
        else "Shizuku authorized · controls not yet verified"
    }.getOrDefault("Shizuku unavailable")
    @OptIn(ExperimentalLayoutApi::class)
    @Composable private fun Screen(refresh: Int, inventoryRefresh:Int, theme:String, onTheme:(String)->Unit) {
        var page by remember { mutableStateOf("Home") }
        var filter by remember { mutableStateOf("All") }
        var query by remember { mutableStateOf("") }
        var message by remember { mutableStateOf("") }
        var list by remember { mutableStateOf<List<AppEntry>?>(null) }
        var usage by remember { mutableStateOf(UsageEvidence(false, null, null)) }
        var selected by remember { mutableStateOf<AppEntry?>(null) }
        var recoverySection by remember { mutableStateOf<String?>(null) }
        var detailSection by remember(selected?.packageName,selected?.lastUpdated,page,recoverySection) {
            mutableStateOf(recoverySection ?: when(page){"Background Activity","Power Saver"->"power";"Notifications"->"notifications";"Monitor"->"activity";"Security"->"privacy";else->"overview"})
        }
        val detailSections=remember{listOf("overview" to R.string.detail_overview,"power" to R.string.detail_power,"notifications" to R.string.detail_notifications,"network" to R.string.detail_network,"privacy" to R.string.detail_privacy,"manager" to R.string.detail_manager,"activity" to R.string.detail_activity,"components" to R.string.detail_components)}
        val scope=rememberCoroutineScope()
        var backgroundEvidence by remember(selected?.packageName,selected?.lastUpdated, refresh) { mutableStateOf<String?>(null) }
        var probing by remember { mutableStateOf(false) }
        var inspection by remember(selected?.packageName,selected?.lastUpdated,detailSection,inventoryRefresh) { mutableStateOf<AppInspection?>(null) }
        var diagnostics by remember { mutableStateOf<DeviceDiagnostics?>(null) }
        var sampleRequest by remember { mutableIntStateOf(0) }
        var sort by remember { mutableStateOf("Name") }
        var powerProfile by rememberSaveable { mutableStateOf("Intelligent") }
        var notificationCounts by remember { mutableStateOf(NotificationEvidence.snapshot()) }
        var notificationAccess by remember { mutableStateOf(false) }
        var checked by remember { mutableStateOf(setOf<String>()) }
        var oemSelection by remember { mutableStateOf(OemSelection()) }
        var reviewTargets by remember { mutableStateOf<List<AppEntry>>(emptyList()) }
        val systemReviewStore=remember { SystemReviewStore(this@MainActivity) }
        var reviewedPackages by remember { mutableStateOf<Set<String>>(emptySet()) }
        LaunchedEffect(list,filter,refresh,selected?.packageName){
            reviewedPackages=if(filter=="Reviewed")withContext(Dispatchers.IO){list.orEmpty().filter{it.system&&systemReviewStore.approved(it)}.map{it.packageName}.toSet()}else emptySet()
        }
        val matches=remember(list,filter,query,reviewedPackages){
            list.orEmpty().filter{
                (when(filter){"System"->it.system;"User"->!it.system;"Disabled"->!it.enabled;"Reviewed"->it.system&&it.packageName in reviewedPackages;"No launcher"->it.launcherDeclared==false;else->true})&&
                    (it.label.contains(query,true)||it.packageName.contains(query,true))
            }
        }
        val filtered=remember(matches,sort){if(sort=="Recent")matches.sortedByDescending{it.lastUpdated}else matches}
        val oemSelected=remember(list,oemSelection){list.orEmpty().filter{oemSelection.contains(it)}}
        var reviewOrigin by remember { mutableStateOf("Background Activity") }
        LaunchedEffect(page,detailSection,refresh,sampleRequest) {
            if(page in setOf("Notifications","Settings")||selected!=null&&detailSection=="notifications"){
                notificationAccess=withContext(Dispatchers.IO){NotificationEvidence.accessGranted(this@MainActivity)}
                notificationCounts=NotificationEvidence.snapshot()
            }
        }
        LaunchedEffect(page,filter,query) { checked=emptySet() }
        LaunchedEffect(page){if(page!="Autostart"&&page!="Bulk Autostart")oemSelection=OemSelection()}
        LaunchedEffect(selected?.packageName,selected?.lastUpdated,detailSection,refresh) {
            inspection=null
            val pkg=selected?.packageName
            if(pkg!=null&&detailSection in setOf("manager","components")) inspection=withContext(Dispatchers.IO) { inspectApp(this@MainActivity,pkg) }
        }
        LaunchedEffect(page, refresh, sampleRequest) {
            if(page=="Monitor" || page=="Security") {
                diagnostics=withContext(Dispatchers.IO) { readDeviceDiagnostics(this@MainActivity) }
            }
        }
        LaunchedEffect(inventoryRefresh) {
            withFrameNanos { }
            val result=withContext(Dispatchers.IO) {
                val scanContext=kotlin.coroutines.coroutineContext
                try{Result.success(inventory(this@MainActivity){scanContext.ensureActive()})}
                catch(e:CancellationException){throw e}
                catch(e:Exception){Result.failure(e)}
            }
            result.onSuccess { refreshed->
                list=refreshed
                oemSelection=oemSelection.retainMatching(refreshed)
                selected?.let{old->selected=refreshed.firstOrNull{it.packageName==old.packageName && it.uid==old.uid && it.signatureSha256==old.signatureSha256}}
            }.onFailure { list=null;selected=null;oemSelection=OemSelection();message="Inventory unavailable" }
        }
        val needsUsage=if(selected!=null)detailSection in setOf("overview","activity") else page in setOf("Background Activity","Power Saver","Bulk Background","Settings")
        LaunchedEffect(needsUsage,inventoryRefresh){
            if(needsUsage){
                usage=UsageEvidence(false,null,null)
                usage=withContext(Dispatchers.IO){readUsageEvidence(this@MainActivity)}
            }
        }
        var status by remember{mutableStateOf("Checking Shizuku")}
        var setupState by remember{mutableStateOf(ShizukuState.UNKNOWN)}
        LaunchedEffect(refresh){
            val evidence=withContext(Dispatchers.IO){connection() to ShizukuSetup.state(this@MainActivity)}
            status=evidence.first;setupState=evidence.second
        }
        fun setupAction() {
            val ok=when(ShizukuSetup.state(this@MainActivity)) {
                ShizukuState.MISSING -> ShizukuSetup.download(this@MainActivity)
                ShizukuState.STOPPED, ShizukuState.READY -> ShizukuSetup.open(this@MainActivity)
                ShizukuState.CONSENT -> runCatching { Shizuku.requestPermission(101); true }.getOrDefault(false)
                ShizukuState.UNKNOWN -> ShizukuSetup.guide(this@MainActivity)
            }
            if(!ok) message="Unable to open Shizuku setup"
        }
        var battery by remember{mutableStateOf<Intent?>(null)}
        LaunchedEffect(refresh,sampleRequest){battery=withContext(Dispatchers.IO){registerReceiver(null,IntentFilter(Intent.ACTION_BATTERY_CHANGED))}}
        val level=battery?.getIntExtra(BatteryManager.EXTRA_LEVEL,-1) ?: -1
        val scale=battery?.getIntExtra(BatteryManager.EXTRA_SCALE,-1) ?: -1
        val percent=if(level>=0 && scale>0) "${level*100/scale}%" else "Unavailable"
        val screenWidth=LocalConfiguration.current.screenWidthDp
        val fontScale=LocalDensity.current.fontScale
        val compact=screenWidth<380 || fontScale>1.35f
        val sidePadding=maxOf(16.dp,((screenWidth-840)/2).dp)
        BackHandler(enabled=selected!=null||page!="Home") {
            if(selected!=null){selected=null;recoverySection=null} else {page=if(page in setOf("Bulk Background","Bulk Notifications","Notification Review","Bulk Autostart","Bulk Force Stop","Bulk Freeze"))reviewOrigin else "Home";filter="All";query=""}
        }
        val browseListState=rememberLazyListState()
        val detailListState=key(selected?.packageName,selected?.lastUpdated,detailSection){rememberLazyListState()}
        Scaffold(topBar={
            Surface {
                Column(Modifier.fillMaxWidth().statusBarsPadding().padding(horizontal=sidePadding, vertical=8.dp), verticalArrangement=Arrangement.spacedBy(6.dp)) {
                    Brand(false)
                    ShizukuSetupCard(setupState, onAction={setupAction()}, onHelp={if(!ShizukuSetup.guide(this@MainActivity)) message="Setup guide unavailable"})
                }
            }
        }, bottomBar={NavigationBar { listOf("Home","Apps","Monitor","Security","Settings").forEach { item ->
            NavigationBarItem(selected=page==item,onClick={page=item;selected=null;recoverySection=null;filter="All";query=""},icon={Icon(painterResource(navigationIcon(item)),contentDescription=null)},label={Text(stringResource(pageLabel(item)),maxLines=2)})
        } } }) { pad ->
            LazyColumn(state=if(selected!=null)detailListState else browseListState,contentPadding=PaddingValues(horizontal=sidePadding,vertical=16.dp),verticalArrangement=Arrangement.spacedBy(12.dp),modifier=Modifier.padding(pad).fillMaxSize()) {
                if(message.isNotEmpty()) item { Text(message); TextButton(onClick={message=""}){Text("Dismiss")} }
                if(selected!=null) {
                    val a=selected!!
                    item(key="detail-header") {
                        TextButton(onClick={selected=null;recoverySection=null}) { Text(stringResource(R.string.exp_back)) }
                        Text(a.label,style=MaterialTheme.typography.titleLarge,modifier=Modifier.semantics{heading()})
                        Text(a.packageName,style=MaterialTheme.typography.bodySmall)
                        FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                            detailSections.forEach{(id,label)->
                                FilterChip(selected=detailSection==id,onClick={detailSection=id},label={Text(stringResource(label))})
                            }
                        }
                        Text(stringResource(R.string.detail_operation_notice),style=MaterialTheme.typography.bodySmall)
                    }
                    when(detailSection){
                        "overview" -> {
                            item(key="overview-"+a.packageName+"-"+a.lastUpdated){
                        Text("Version ${a.version} · SDK ${a.targetSdk} · UID ${a.uid}")
                        Text(if(a.system) "System app · review required" else "User app")
                        Text(when(a.launcherDeclared){true->"Visible launcher declaration";false->"No visible launcher declaration";null->"Launcher evidence unavailable"})
                        Text(a.protectionStatus ?: "Protection evidence unavailable")
                        Text("UID scope: ${if(a.uniqueUid) "One visible package" else "Shared or unverified"}")
                        Text("Signing SHA-256: ${a.signatureSha256 ?: "Unavailable"}",style=MaterialTheme.typography.bodySmall)
                        val dateFormat=remember { java.text.DateFormat.getDateTimeInstance() }
                        Text("Installed: ${dateFormat.format(java.util.Date(a.firstInstalled))}")
                        Text("Updated: ${dateFormat.format(java.util.Date(a.lastUpdated))}")
                        Text("Installer: ${a.installer ?: "Unknown"}")
                        Text("Foreground use (OS daily usage buckets): ${formatUsage(usage.foregroundMs?.get(a.packageName))}")
                        Text("Last used: ${usage.lastUsedMs?.get(a.packageName)?.takeIf{it>0}?.let{dateFormat.format(java.util.Date(it))} ?: "Unavailable"}")

                                Button(onClick={if(!openAppSettings(this@MainActivity,a,false)) message="Settings unavailable"}) { Text("Open app settings") }
                                Text("Declared permissions",style=MaterialTheme.typography.titleMedium)
                            }
                            items(a.declared.distinct(),key={p->"permission:"+p}){p->Text("$p · ${if(p in a.granted) "Granted" else "Not granted"}")}
                        }
                        "power" -> item(key="power-"+a.packageName+"-"+a.lastUpdated){
                        var exemption by remember(a.packageName,a.lastUpdated,refresh){mutableStateOf<Boolean?>(null)}
                        LaunchedEffect(a.packageName,a.lastUpdated,refresh){exemption=withContext(Dispatchers.IO){batteryExemption(this@MainActivity,a.packageName)}}
                        Text("Battery optimization exemption: ${when(exemption){true->"Exempt";false->"Not exempt";null->"Unavailable"}}")
                        Text("Actual OEM background restriction: not verified")
                        OutlinedButton(enabled=!probing && setupState==ShizukuState.READY,onClick={
                            probing=true
                            val targetAtStart=a
                            scope.launch {
                                try {
                                    val value=probeBackground(this@MainActivity,a)
                                    if(selected?.let{it.packageName==targetAtStart.packageName&&it.uid==targetAtStart.uid&&it.lastUpdated==targetAtStart.lastUpdated&&it.signatureSha256==targetAtStart.signatureSha256}==true) backgroundEvidence=value
                                } finally { probing=false }
                            }
                        }) { Text(if(probing) "Reading…" else "Read background AppOps") }
                        backgroundEvidence?.let { Text(it,style=MaterialTheme.typography.bodySmall) }
                        Text("Read-only AOSP evidence; OEM settings may differ.",style=MaterialTheme.typography.bodySmall)
                        key(a.packageName,a.lastUpdated) { BackgroundControlPanel(a,setupState==ShizukuState.READY); StandbyControlPanel(a,setupState==ShizukuState.READY) }

                            SystemReviewPanel(a)
                            SystemTrialPanel(a,setupState==ShizukuState.READY)
                        }
                        "notifications" -> item(key="notifications-"+a.packageName+"-"+a.lastUpdated){
                        Text(if(android.os.Build.VERSION.SDK_INT>=33 && "android.permission.POST_NOTIFICATIONS" in a.declared) "Notification runtime grant: ${if("android.permission.POST_NOTIFICATIONS" in a.granted) "Granted" else "Not granted"}" else "Notification enable state: unavailable")
                        Button(onClick={if(!openAppSettings(this@MainActivity,a,false)) message="Settings unavailable"}) { Text("Open app settings") }
                        OutlinedButton(onClick={if(!openAppSettings(this@MainActivity,a,true)) message="Settings unavailable"}) { Text("Open notification settings") }
                        key(a.packageName,a.lastUpdated) { NotificationControlPanel(a,setupState==ShizukuState.READY); NotificationChannelsPanel(a) }

                        if(notificationAccess && notificationCounts.active) {
                            val count=notificationCounts.counts[a.packageName] ?: 0
                            Text("Observed notification post events: $count")
                        } else Text("Notification event history unavailable")

                        }
                        "network" -> item(key="network-"+a.packageName+"-"+a.lastUpdated){
                            FirewallPanel(a)
                            AppNetworkPanel(a)
                            NetworkPolicyPanel(a,setupState==ShizukuState.READY)
                        }
                        "privacy" -> item(key="privacy-"+a.packageName+"-"+a.lastUpdated){
                            PermissionAuditPanel(a)
                            SensorPermissionPanel(a,setupState==ShizukuState.READY)
                            IndicatorReviewPanel(a)
                            SpecialAccessPanel(a,setupState==ShizukuState.READY)
                        }
                        "manager" -> item(key="manager-"+a.packageName+"-"+a.lastUpdated){
                        Text("Installed APKs: "+(inspection?.apkBytes?.let { android.text.format.Formatter.formatFileSize(this@MainActivity,it) } ?: "Unavailable"))
                        Text("Split APKs: "+(inspection?.splitCount?.toString() ?: "Unavailable"))
                        Text("APK size excludes user data and cache.",style=MaterialTheme.typography.bodySmall)
                        fun storageSize(value:Long?)=value?.let { android.text.format.Formatter.formatFileSize(this@MainActivity,it) } ?: "Unavailable"
                        Text("OS app storage: ${storageSize(inspection?.storageAppBytes)}")
                        Text("OS data size (includes cache): ${storageSize(inspection?.storageDataBytes)}")
                        Text("OS cache: ${storageSize(inspection?.storageCacheBytes)}")

                            ApkExportPanel(a)
                            AppLifecyclePanel(a)
                            StorageControlPanel(a,setupState==ShizukuState.READY)
                            FreezePanel(a,setupState==ShizukuState.READY)
                        }
                        "activity" -> item(key="activity-"+a.packageName+"-"+a.lastUpdated){
                            ActivityHistoryPanel(a)
                            UsageReviewPanel(a)
                            HibernationPanel(a,setupState==ShizukuState.READY)
                            BatteryEvidencePanel(a,setupState==ShizukuState.READY)
                        }
                        "components" -> {
                            item(key="component-review-"+a.packageName+"-"+a.lastUpdated){ComponentReviewPanel(a)}
                    item {
                        Text("Declared components",style=MaterialTheme.typography.titleMedium)
                        Text(inspection?.failure ?: inspection?.components?.let { "${it.size} declared · ${it.count { row -> row.exported }} exported" } ?: "Inspecting…")
                        Text("Exported does not mean vulnerable. Runtime access may be restricted.",style=MaterialTheme.typography.bodySmall)
                    }
                    items(inspection?.components.orEmpty()) { component ->
                        Column {
                            Text(component.kind+" · "+component.name,style=MaterialTheme.typography.bodyMedium)
                            Text("${if(component.exported) "Exported" else "Not exported"} · ${if(component.enabled) "Manifest enabled" else "Disabled"}",style=MaterialTheme.typography.bodySmall)
                            component.declaredPermission?.let { Text("Declared access: $it",style=MaterialTheme.typography.bodySmall) }
                        }
                    }

                        }
                    }
                } else when(page) {
                    "Home" -> {
                        item { AdBlockDnsPanel(setupState==ShizukuState.READY,quick=true,onOpen={page="Ad Block DNS"}) }
                        item {
                            if(compact) Column(verticalArrangement=Arrangement.spacedBy(12.dp)){
                                Tile(stringResource(R.string.exp_background),stringResource(R.string.exp_background_detail)){page="Background Activity"}
                                Tile(stringResource(R.string.exp_notifications),stringResource(R.string.exp_notifications_detail)){page="Notifications"}
                            } else Row(horizontalArrangement=Arrangement.spacedBy(12.dp)){
                                Tile(stringResource(R.string.exp_background),stringResource(R.string.exp_background_detail),Modifier.weight(1f)){page="Background Activity"}
                                Tile(stringResource(R.string.exp_notifications),stringResource(R.string.exp_notifications_detail),Modifier.weight(1f)){page="Notifications"}
                            }
                        }
                        item { Tile(stringResource(R.string.exp_power_saver),stringResource(R.string.exp_power_detail)){page="Power Saver"} }
                        item { Tile(stringResource(R.string.oem_title),stringResource(R.string.oem_bulk_detail)){page="Autostart"} }
                        item { Text("Battery: $percent · Installed packages: ${list?.size?.toString() ?: "Not yet read"}"); Text("Device-reported battery level; no estimated savings.") }
                        item { Tile(stringResource(R.string.exp_security),stringResource(R.string.exp_security_detail)){page="Security"} }
                        item { FirewallStatusPanel() }
                        item { Tile(stringResource(R.string.exp_time_machine),stringResource(R.string.exp_time_machine_detail)){page="Time Machine"} }
                        item { Tile(stringResource(R.string.exp_recovery),stringResource(R.string.exp_recovery_detail)){page="Recovery Center"} }
                        item { Tile("Ad Block DNS","Encrypted DNS and family filtering"){page="Ad Block DNS"} }
                        item { Tile("Install local APK","Review package, signer and file hash"){page="Install APK"} }
                        item { Tile("Restore preinstalled apps","Review retained system packages"){page="Restore preinstalled"} }
                        item { Tile(stringResource(R.string.exp_network_power),stringResource(R.string.exp_network_power_detail)){page="Monitor"} }
                        item { Tile(stringResource(R.string.exp_power_history),stringResource(R.string.exp_power_history_detail)){page="Power History"} }
                    }
                    "Apps","Background Activity","Notifications","Power Saver","Autostart" -> {
                        item { Text(stringResource(if(page=="Autostart")R.string.oem_title else pageLabel(page)),style=MaterialTheme.typography.titleLarge,modifier=Modifier.semantics{heading()})
                            if(page=="Autostart") Text(stringResource(R.string.oem_bulk_detail))
                            else if(page!="Apps") Text("Scoped AOSP background control is available for eligible targets; device support remains unverified. Native settings remain available.")
                            if(page=="Power Saver") {
                                Text("Profile preview",style=MaterialTheme.typography.titleMedium)
                                listOf(listOf("Balanced","Intelligent"),listOf("Maximum","Custom"),listOf("Gaming","Work","Night")).forEach { group ->
                                    Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                                        group.forEach { p -> FilterChip(selected=powerProfile==p,onClick={powerProfile=p},label={Text(p)}) }
                                    }
                                }
                                Text("Select apps to preview supported AOSP profile changes. Notifications remain unchanged. Smart Control is OEM-dependent; no automatic writes or savings claims.")
                            }
                            if(page=="Notifications") {
                                Text(if(notificationAccess && notificationCounts.active) "Local notification event counting is connected." else "Optional notification access is not connected.")
                                Text("Only package-level event counts; no message bodies or titles retained.")
                                TextButton(onClick={runCatching {startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))}.onFailure{message="Notification access settings unavailable"}}) { Text("Manage notification access") }
                                TextButton(onClick={sampleRequest++}) { Text("Refresh event counts") }
                            }
                            if(page=="Background Activity" || page=="Power Saver") {
                                if (!usage.accessGranted) {
                                    Text("Usage Access is optional. Grant it to see Android-reported foreground activity.")
                                    TextButton(onClick={
                                        runCatching { startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
                                            .onFailure { message="Usage Access settings unavailable" }
                                    }) { Text("Manage Usage Access") }
                                } else Text("Usage history is device-reported; foreground use is not background activity.")
                            }
                            OutlinedTextField(query,{query=it},label={Text(stringResource(R.string.exp_search))},modifier=Modifier.fillMaxWidth(),singleLine=true)
                            FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp)) { listOf("All","User","System").forEach { f -> FilterChip(selected=filter==f,onClick={filter=f},label={Text(f)}) } }
                            FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                                FilterChip(selected=filter=="Disabled",onClick={filter="Disabled"},label={Text("Disabled")})
                                FilterChip(selected=filter=="Reviewed",onClick={filter="Reviewed"},label={Text("Reviewed system")})
                                FilterChip(selected=filter=="No launcher",onClick={filter="No launcher"},label={Text("No launcher")})
                                TextButton(onClick={sort=if(sort=="Name") "Recent" else "Name"}) { Text("Sort: $sort") }
                            }
                        }
                        if(page=="Autostart") {
                            item {
                                val selectable=remember(filtered){filtered.filter{it.signatureSha256!=null}}
                                val allSelected=selectable.isNotEmpty()&&selectable.all{oemSelection.contains(it)}
                                Row(verticalAlignment=Alignment.CenterVertically){
                                    Checkbox(checked=allSelected,onCheckedChange={v->oemSelection=oemSelection.set(selectable,v)})
                                    Text(stringResource(R.string.oem_select_filtered,selectable.size))
                                }
                                Text(stringResource(R.string.oem_selected,oemSelected.size,filtered.count{oemSelection.contains(it)}),style=MaterialTheme.typography.bodySmall)
                                val riskCount=remember(oemSelected){oemSelected.count{autostartWarning(it.packageName,it.protectionStatus,it.system)}}
                                if(riskCount>0)Text(stringResource(R.string.oem_risk_count,riskCount),color=MaterialTheme.colorScheme.error)
                                Button(enabled=oemSelected.isNotEmpty(),onClick={reviewTargets=oemSelected.toList();reviewOrigin=page;page="Bulk Autostart"},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(stringResource(R.string.oem_bulk_review,oemSelected.size))}
                                TextButton(enabled=oemSelected.isNotEmpty(),onClick={oemSelection=OemSelection()}){Text(stringResource(R.string.oem_clear))}
                                Text(stringResource(R.string.oem_selection_notice),style=MaterialTheme.typography.bodySmall)
                            }
                        } else if(page!="Apps") {
                            item {
                                val targets=filtered.map { it.packageName }.toSet()
                                Row(verticalAlignment=Alignment.CenterVertically) {
                                    Checkbox(checked=targets.isNotEmpty() && checked.containsAll(targets),onCheckedChange={ checked=if(it) targets else emptySet() })
                                    Text("Select all filtered (${targets.size})")
                                }
                                Text("${checked.size} selected",style=MaterialTheme.typography.bodySmall)
                                if(checked.isNotEmpty()) {
                                    val selection=filtered.filter { it.packageName in checked }
                                    Text("System apps requiring review: ${selection.count { it.system }}")
                                    Text("Protected roles: ${selection.count { it.protectionStatus?.startsWith("Protected")==true }}")
                                    if(page=="Background Activity" || page=="Power Saver" || page=="Notifications"){
                                        Button(onClick={
                                            reviewTargets=selection.toList()
                                            reviewOrigin=page
                                            page=if(page=="Notifications")"Notification Review" else "Bulk Background"
                                        }) {Text(if(page=="Notifications")"Review notification settings" else "Preview bulk AOSP changes")}
                                    }
                                    if(page=="Background Activity" || page=="Power Saver") OutlinedButton(onClick={
                                        reviewTargets=selection.toList();reviewOrigin=page;page="Bulk Force Stop"
                                    }) {Text(stringResource(R.string.bulk_stop_title))}
                                    if(page=="Background Activity" || page=="Power Saver") OutlinedButton(onClick={
                                        reviewTargets=selection.toList();reviewOrigin=page;page="Bulk Freeze"
                                    }) {Text(stringResource(R.string.bulk_freeze_title))}
                                    if(page=="Notifications") OutlinedButton(onClick={
                                        reviewTargets=selection.toList();reviewOrigin=page;page="Bulk Notifications"
                                    }) {Text("Preview direct notification changes")}
                                    TextButton(onClick={checked=emptySet()}) { Text("Clear selection") }
                                }
                            }
                        }
                        items(filtered,key={it.packageName}) { a ->
                            Row(verticalAlignment=Alignment.CenterVertically) {
                            if(page=="Autostart") Checkbox(checked=oemSelection.contains(a),enabled=a.signatureSha256!=null,onCheckedChange={v->oemSelection=oemSelection.set(listOf(a),v)})
                            else if(page!="Apps") Checkbox(checked=a.packageName in checked,onCheckedChange={enabled->checked=if(enabled) checked+a.packageName else checked-a.packageName})
                            if(page=="Autostart") {
                                Column(Modifier.weight(1f)){
                                    Tile(a.label,a.packageName,modifier=Modifier.fillMaxWidth()){selected=a}
                                    if(autostartWarning(a.packageName,a.protectionStatus,a.system))Text(stringResource(R.string.oem_risk_label),color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.labelMedium)
                                    if(a.signatureSha256==null)Text(stringResource(R.string.oem_identity_unknown),style=MaterialTheme.typography.bodySmall)
                                }
                            } else Tile(a.label, when(page) {
                                "Power Saver" -> remember(powerProfile,a.packageName,a.protectionStatus,a.system,usage.foregroundMs?.get(a.packageName)){NativeCore.profile(powerProfile,a.packageName,a.protectionStatus?.startsWith("Protected")!=false,a.system,usage.foregroundMs?.get(a.packageName)) ?: "Policy engine unavailable"}
                                "Notifications" -> if(notificationAccess && notificationCounts.active) "Observed post events: ${notificationCounts.counts[a.packageName] ?: 0}" else "Notification event history unavailable"
                                "Background Activity" -> "Foreground use: ${formatUsage(usage.foregroundMs?.get(a.packageName))} · ${if(a.system) "System · review required" else "User"}"
                                else -> "${a.packageName} · ${if(a.system) "System · review required" else "User"}"
                            },modifier=Modifier.weight(1f)){selected=a}
                            }
                        }
                        if(filtered.isEmpty()) item { Text(if(list==null) "Inventory loading or unavailable" else "No matching apps") }
                        if(page=="Power Saver") item { Text("Messenger restriction may delay notifications. Suggestions are not measured system settings.") }
                    }
                    "Monitor" -> {
                        item { Text("Battery health & diagnostics",style=MaterialTheme.typography.titleLarge);Text("Battery level: $percent")
                            val temp=battery?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE,Int.MIN_VALUE)
                            Text("Temperature: ${if(temp!=null&&temp!=Int.MIN_VALUE) "${temp/10.0} °C" else "Unavailable"}")
                            val voltage=battery?.getIntExtra(BatteryManager.EXTRA_VOLTAGE,-1)
                            Text("Voltage: ${if(voltage!=null&&voltage>0) "$voltage mV" else "Unavailable"}")
                            TextButton(onClick={sampleRequest++}) { Text("Refresh measurements") }
                            val d=diagnostics
                            fun size(v:Long?)=v?.let { android.text.format.Formatter.formatFileSize(this@MainActivity,it) } ?: "Unavailable"
                            Text("Battery health: ${d?.health ?: "Unavailable"}")
                            Text("Instant current: ${d?.currentMicroamps?.let { "${it/1000.0} mA" } ?: "Unavailable"}")
                            Text("Remaining charge: ${d?.chargeMicroampHours?.let { "${it/1000.0} mAh" } ?: "Unavailable"}")
                            Text("Battery cycles: ${d?.cycleCount ?: "Unavailable"}")
                            Text("Thermal status: ${d?.thermal ?: "Unavailable"}")
                            Text("System power saver: ${when(d?.powerSave){true->"On";false->"Off";null->"Unavailable"}}")
                            Text("Available RAM: ${size(d?.memoryAvailableBytes)} / ${size(d?.memoryTotalBytes)}")
                            Text("Network totals since boot",style=MaterialTheme.typography.titleMedium)
                            Text("Received: ${size(d?.rxBytes)} · Sent: ${size(d?.txBytes)}")
                            Text("Mobile received: ${size(d?.mobileRxBytes)} · Sent: ${size(d?.mobileTxBytes)}")
                            Text("Sample: ${d?.sampledAt?.let { java.text.DateFormat.getDateTimeInstance().format(java.util.Date(it)) } ?: "Unavailable"}")
                            Text("Device counters, not per-app flows. Optional local network sessions are shown separately.")
                            FirewallStatusPanel()
                            SelfDiagnosticsPanel()
                        }
                        item { BatteryRankingPanel(list.orEmpty(),setupState==ShizukuState.READY) }
                    }
                    "Security" -> {
                        item { DeviceSecurityPanel() }
                        item { Text("Static app audit",style=MaterialTheme.typography.titleLarge);Text("Indicators are not proof of malware. No remote lookup or score."); Text("Android security patch: ${diagnostics?.securityPatch?.ifBlank { "Unavailable" } ?: "Unavailable"}") }
                        val findings=list.orEmpty().filter{!it.findings.isNullOrBlank()}
                        items(findings,key={it.packageName}) { a -> Tile(a.label,a.findings!!){selected=a} }
                        if(findings.isEmpty()) item { Text("No reported indicators; this is not a clean-device guarantee.") }
                        if(list?.any{it.findings==null}!=false) item { Text("Coverage incomplete: native audit unavailable for some or all apps.") }
                    }
                    "Bulk Freeze" -> { item { BulkFreezePanel(reviewTargets,setupState==ShizukuState.READY){page=reviewOrigin} } }
                    "Bulk Force Stop" -> { item { BulkForceStopPanel(reviewTargets,setupState==ShizukuState.READY){page=reviewOrigin} } }
                    "Bulk Autostart" -> { item { OemBulkPanel(reviewTargets){page=reviewOrigin} } }
                    "Bulk Background" -> { item { BulkBackgroundPanel(reviewTargets,setupState==ShizukuState.READY,if(reviewOrigin=="Power Saver")powerProfile else null,usage.foregroundMs){page=reviewOrigin} } }
                    "Notification Review" -> { item { NotificationReviewPanel(reviewTargets){page=reviewOrigin} } }
                    "Bulk Notifications" -> { item { BulkNotificationPanel(reviewTargets,setupState==ShizukuState.READY){page=reviewOrigin} } }
                    "Recovery Center" -> { item { RecoveryCenter(onOpen={app,section->recoverySection=section;selected=app},onBack={page="Home";recoverySection=null}) } }
                    "Power History" -> { item { PowerHistoryPanel{page="Home"} } }
                    "Restore preinstalled" -> { item { PreinstalledRestorePanel(setupState==ShizukuState.READY) } }
                    "Ad Block DNS" -> { item { AdBlockDnsPanel(setupState==ShizukuState.READY) } }
                    "Install APK" -> { item { ApkInstallPanel() } }
                    "Time Machine" -> { item { SnapshotPanel(); SnapshotRestorePanel(setupState==ShizukuState.READY) } }
                    "Capabilities" -> { item { CapabilityPanel() } }
                    "Settings" -> {
                        item { NotificationTestPanel() }
                        item { ExperienceSettingsPanel(theme,onTheme,onLanguage={ lang -> if(ExperiencePreferences.setLanguage(this@MainActivity,lang)) recreate() }) }
                        item { Text("Shizuku authorization",style=MaterialTheme.typography.titleLarge);Text(status)
                            OutlinedButton(onClick={page="Capabilities"}) { Text("Device capability scanner") }
                            Text("Use the Shizuku setup card above to install, start or authorize.")
                            Text("Scoped AOSP background mode changes require explicit confirmation, verified identity and undo evidence. Device support remains unverified.")
                            TextButton(onClick={runCatching{ startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }.onFailure{message="Usage Access settings unavailable"}}) {
                                Text(if(usage.accessGranted) "Usage Access: granted" else "Manage Usage Access")
                            }
                            TextButton(onClick={runCatching{ startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }.onFailure{message="Battery settings unavailable"}}) { Text("Battery optimization settings") }
                            TextButton(onClick={runCatching{ startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }.onFailure{message="Notification access settings unavailable"}}) { Text(if(notificationAccess) "Notification access: granted" else "Manage notification access") }
                            Text("Offline · No analytics · No ads")
                            Text("Android API ${android.os.Build.VERSION.SDK_INT} · ${android.os.Build.MANUFACTURER}")
                        }
                    }
                }
            }
        }
    }
    @Composable private fun Brand(opening: Boolean) {
        Row(modifier=Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically,
            horizontalArrangement=if(opening) Arrangement.Center else Arrangement.Start) {
            if (!opening) Image(painterResource(R.drawable.brand_mark),contentDescription=null,modifier=Modifier.size(44.dp))
            Column(horizontalAlignment=if(opening) Alignment.CenterHorizontally else Alignment.Start,
                modifier=Modifier.padding(horizontal=12.dp)) {
                if(opening) Image(painterResource(R.drawable.brand_mark),contentDescription=null,modifier=Modifier.size(100.dp))
                Text("Amar Security",style=if(opening) MaterialTheme.typography.headlineLarge else MaterialTheme.typography.headlineSmall,fontWeight=FontWeight.Bold)
                Text("JR Security",style=MaterialTheme.typography.labelMedium.copy(letterSpacing=1.2.sp),color=MaterialTheme.colorScheme.primary,fontWeight=FontWeight.Medium)
            }
        }
    }
    @Composable private fun Tile(title:String,detail:String,modifier:Modifier=Modifier,onClick:()->Unit) {
        Card(onClick=onClick,modifier=modifier.fillMaxWidth().heightIn(min=48.dp).then(if(android.animation.ValueAnimator.areAnimatorsEnabled()) Modifier.animateContentSize(tween(180)) else Modifier),shape=androidx.compose.foundation.shape.RoundedCornerShape(20.dp)) {
            Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(6.dp)) {
                Text(title,style=MaterialTheme.typography.titleMedium,fontWeight=FontWeight.SemiBold); Text(detail,style=MaterialTheme.typography.bodyMedium)
            }
        }
    }
}
