package `in`.amar.security

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// Public API evidence only. A granted POST_NOTIFICATIONS permission does not
// establish that every channel can post, and power allowlisting is not an OEM mode.
internal fun nativeNotificationGrant(api:Int,declared:Boolean,granted:Boolean):Boolean? =
    if(api>=33&&declared)granted else null

@Suppress("DEPRECATION")
private fun nativeIdentity(c:Context,a:AppEntry):Boolean=runCatching{
    val p=c.packageManager.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
    currentUser(a.uid)&&a.signatureSha256!=null&&p.applicationInfo?.uid==a.uid&&
        p.lastUpdateTime==a.lastUpdated&&signingDigest(p)==a.signatureSha256
}.getOrDefault(false)

@Composable internal fun NativeControlList(notification:Boolean,kind:Int,apps:List<AppEntry>?,refresh:Int,ready:Boolean,onDirect:()->Unit){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val access=rememberAccessState(refresh)
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var query by remember{mutableStateOf("")}
    var rows by remember{mutableStateOf<List<AppEntry>>(emptyList())}
    var power by remember{mutableStateOf<Map<String,Boolean?>>(emptyMap())}
    var totals by remember{mutableStateOf<Map<Int,Long>?>(null)}
    var counts by remember{mutableStateOf<NotificationEvidence.Snapshot?>(null)}
    var busy by remember{mutableStateOf(false)}
    var opening by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    fun settings(action:String){
        runCatching{c.startActivity(Intent(action))}.onFailure{message=tr("Android settings unavailable","Android সেটিংস পাওয়া যায়নি")}
    }
    LaunchedEffect(apps,refresh,notification,kind){
        rows=emptyList();power=emptyMap();totals=null;counts=null
        if(apps==null)return@LaunchedEffect
        busy=true
        try{
            withContext(Dispatchers.IO){
                val roles=readProtectedRoles(c)
                val visible=apps.filter{a->
                    kotlin.coroutines.coroutineContext.ensureActive()
                    a.enabled&&a.packageName!=c.packageName&&a.packageName!=ShizukuSetup.PACKAGE&&
                    // System packages are shown only for native review, not claimed writable.
                    (!a.system||(roles.complete&&a.launcherDeclared==true&&a.packageName !in roles.protectedPackages))&&nativeIdentity(c,a)
                }
                val battery=if(!notification&&kind==0){
                    val pm=c.getSystemService(PowerManager::class.java)
                    visible.associate{a->
                        kotlin.coroutines.coroutineContext.ensureActive()
                        a.packageName to runCatching{pm?.isIgnoringBatteryOptimizations(a.packageName)}.getOrNull()
                    }
                }else emptyMap()
                val usage=if(!notification&&kind==1&&readUsageEvidence(c).accessGranted)dataReview(c,visible,System.currentTimeMillis())else null
                val events=if(notification&&NotificationEvidence.accessGranted(c))NotificationEvidence.snapshot()else null
                withContext(Dispatchers.Main.immediate){rows=visible;power=battery;totals=usage;counts=events}
            }
        }catch(e:CancellationException){throw e}catch(_:Exception){message=tr("Some evidence unavailable","কিছু তথ্য পাওয়া যায়নি")}
        finally{busy=false}
    }
    val visible=remember(rows,query){rows.filter{it.label.contains(query,true)||it.packageName.contains(query,true)}}
    Column(Modifier.fillMaxSize(),verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text(tr("Android settings mode","Android সেটিংস মোড"),style=MaterialTheme.typography.titleMedium)
        Text(tr("No Shizuku required. Read available evidence and change settings in Android. Bulk direct changes require an authorized supported adapter.","Shizuku লাগবে না। উপলব্ধ তথ্য দেখুন ও Android সেটিংসে পরিবর্তন করুন। সরাসরি একসঙ্গে পরিবর্তনের জন্য অনুমোদিত সমর্থিত অ্যাডাপ্টার প্রয়োজন।"),style=MaterialTheme.typography.bodySmall)
        if(notification){
            if(access?.listener==false)MotionTextButton(onClick={settings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)},modifier=Modifier.heightIn(min=48.dp)){Text(tr("Grant notification access","নোটিফিকেশন গণনার অনুমতি"))}
            else if(access?.listener==true)Text(tr("✓ Notification access granted","✓ নোটিফিকেশন অনুমতি আছে"),style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.primary)
        }else if(kind==0){
            MotionTextButton(onClick={settings(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)},modifier=Modifier.heightIn(min=48.dp)){Text(tr("Battery optimization settings","ব্যাটারি অপ্টিমাইজেশন সেটিংস"))}
        }else{
            Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
                if(access?.usage==false)MotionTextButton(onClick={settings(Settings.ACTION_USAGE_ACCESS_SETTINGS)},modifier=Modifier.weight(1f).heightIn(min=48.dp)){Text(tr("Grant usage access","Usage Access দিন"))}
                else if(access?.usage==true)Text(tr("✓ Usage access granted","✓ Usage Access আছে"),modifier=Modifier.weight(1f),style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.primary)
                MotionTextButton(onClick={settings(Settings.ACTION_DATA_USAGE_SETTINGS)},modifier=Modifier.weight(1f).heightIn(min=48.dp)){Text(tr("Data settings","ডেটা সেটিংস"))}
            }
        }
        OutlinedTextField(query,{query=it},singleLine=true,label={Text(tr("Search apps","অ্যাপ খুঁজুন"))},modifier=Modifier.fillMaxWidth())
        if(busy||opening)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.bodySmall)
        if(!busy&&visible.isEmpty())Text(tr("No visible matching apps","মিলেছে এমন অ্যাপ নেই"))
        LazyColumn(Modifier.weight(1f)){
            items(visible,key={it.packageName}){a->
                MotionOutlinedButton(onClick={
                    opening=true;message=""
                    scope.launch{
                        try{
                            val valid=withContext(Dispatchers.IO){nativeIdentity(c,a)}
                            if(!valid||!openAppSettings(c,a,notification))message=tr("App changed or settings unavailable; refresh inventory","অ্যাপ বদলেছে বা সেটিংস পাওয়া যায়নি")
                        }finally{opening=false}
                    }
                },enabled=!opening&&!busy,modifier=Modifier.fillMaxWidth().heightIn(min=48.dp),contentPadding=PaddingValues(12.dp)){
                    Column(Modifier.weight(1f)){
                        Text(a.label,style=MaterialTheme.typography.bodyMedium)
                        val info=if(notification){
                            val grant=nativeNotificationGrant(Build.VERSION.SDK_INT,Manifest.permission.POST_NOTIFICATIONS in a.declared,Manifest.permission.POST_NOTIFICATIONS in a.granted)
                            val events=counts?.takeIf{it.active}?.counts?.get(a.packageName)
                            (when(grant){true->tr("Posting permission granted","নোটিফিকেশন অনুমতি আছে");false->tr("Posting permission denied","নোটিফিকেশন অনুমতি নেই");null->tr("Posting permission unknown","নোটিফিকেশন অনুমতি অজানা")})+
                                if(events!=null)" · "+tr("$events observed posts","$events পর্যবেক্ষিত পোস্ট")else ""
                        }else if(kind==0)when(power[a.packageName]){
                            true->tr("Power allowlisted","ব্যাটারি allowlist-এ আছে")
                            false->tr("Not power allowlisted · mode unknown","ব্যাটারি allowlist-এ নেই · মোড অজানা")
                            null->tr("Power policy unavailable","ব্যাটারি তথ্য অজানা")
                        }else{
                            val bytes=totals?.get(a.uid)?.takeIf{a.uniqueUid}
                            if(bytes!=null)tr("24h background-state: ","২৪ ঘণ্টার ব্যাকগ্রাউন্ড ডেটা: ")+android.text.format.Formatter.formatFileSize(c,bytes)
                            else tr("Background data state unknown","ব্যাকগ্রাউন্ড ডেটা অবস্থা অজানা")
                        }
                        Text(info,style=MaterialTheme.typography.labelSmall)
                    }
                    Text("›")
                }
                Spacer(Modifier.height(4.dp))
            }
        }
        MotionOutlinedButton(onClick=onDirect,enabled=!opening,modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
            Text(if(ready)tr("Direct bulk controls","সরাসরি একসঙ্গে কন্ট্রোল")else tr("Optional · connect Shizuku for bulk controls","ঐচ্ছিক · একসঙ্গে কন্ট্রোলের জন্য Shizuku"))
        }
    }
}
