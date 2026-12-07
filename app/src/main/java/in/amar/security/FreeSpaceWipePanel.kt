package `in`.amar.security

import android.Manifest
import android.os.Build
import android.os.StatFs
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.selection.selectable
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable internal fun FreeSpaceWipePanel() {
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val s by FreeSpaceWipeService.state.collectAsState()
    var passes by remember { mutableIntStateOf(2) }
    var dialog by remember { mutableStateOf(false) }
    var accepted by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    var space by remember { mutableStateOf<Pair<Long,Long>?>(null) }
    var cleanupOk by remember { mutableStateOf(false) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if(!ok) error=tr("Enable notifications before starting.","শুরু করার আগে নোটিফিকেশন চালু করুন।")
    }
    LaunchedEffect(s.active) {
        cleanupOk=if(s.active) false else withContext(Dispatchers.IO){ FreeSpaceWipeService.recover(c) }
        space=withContext(Dispatchers.IO) {
            runCatching { StatFs(c.noBackupFilesDir.path).let { it.totalBytes to it.availableBytes } }.getOrNull()
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical=12.dp),verticalArrangement=Arrangement.spacedBy(12.dp)) {
        ElevatedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(32.dp),colors=CardDefaults.elevatedCardColors(containerColor=MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha=.9f))) {
            Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
                Text(tr("Permanent Delete","পার্মানেন্ট ডিলিট"),style=MaterialTheme.typography.headlineSmall,color=MaterialTheme.colorScheme.error)
                Text(tr("Previously deleted data only · Free space overwrite","শুধু আগে মোছা ডেটার জন্য · খালি স্টোরেজে লেখা"))
                Text(tr("Your existing files will not be deleted by this tool.","এই টুল আপনার বর্তমান কোনো ফাইল মুছবে না।"),style=MaterialTheme.typography.titleMedium)
                Text(tr("Only temporary random data is written to unused internal storage to reduce recovery of previously deleted files. No factory reset or personal file access. Android may independently reclaim caches.","আগে মোছা ফাইল পুনরুদ্ধারের সম্ভাবনা কমাতে শুধু খালি ইন্টারনাল স্টোরেজে অস্থায়ী র‍্যান্ডম ডেটা লেখা হয়। ফ্যাক্টরি রিসেট বা ব্যক্তিগত ফাইল অ্যাক্সেস নয়। Android নিজে ক্যাশ পরিষ্কার করতে পারে।"))
            }
        }
        space?.let {(total,available)->
            OutlinedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)) { Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
                Text(tr("Internal storage","ইন্টারনাল স্টোরেজ"),style=MaterialTheme.typography.titleMedium)
                Text(formatWipeBytes(total),style=MaterialTheme.typography.headlineMedium)
                LinearProgressIndicator(progress={(1f-available.toFloat()/total.coerceAtLeast(1)).coerceIn(0f,1f)},modifier=Modifier.fillMaxWidth())
                Text(tr("Available: ","খালি: ")+formatWipeBytes(available))
                Text(tr("Reserved for system and apps: ","সিস্টেম ও অ্যাপের জন্য সংরক্ষিত: ")+formatWipeBytes(FreeSpaceWipePolicy.reserve(total)))
                Text(tr("Planned maximum per pass: ","প্রতি ধাপে সর্বোচ্চ পরিকল্পিত লেখা: ")+formatWipeBytes(FreeSpaceWipePolicy.budget(total,available)))
            } }
        }
        if(!s.active) {
            Column(verticalArrangement=Arrangement.spacedBy(4.dp)) {
                (2..3).forEach { n ->
                    Surface(shape=RoundedCornerShape(26.dp),color=if(passes==n)MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier=Modifier.fillMaxWidth().selectable(selected=passes==n,onClick={passes=n},role=Role.RadioButton)) {
                        Row(Modifier.padding(14.dp).heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.spacedBy(12.dp)) {
                            RadioButton(selected=passes==n,onClick=null)
                            Column(Modifier.weight(1f)) {
                                Text(if(n==2)tr("Deep","ডিপ") else tr("Advanced","অ্যাডভান্সড"),style=MaterialTheme.typography.titleMedium)
                                Text(if(n==2)tr("2 overwrite passes","২ বার ওভাররাইট") else tr("3 overwrite passes","৩ বার ওভাররাইট"),style=MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                Text(tr("Deep and Advanced differ in write passes, not guaranteed security. This is not a file cleaner, factory reset, or certified erase. Trash, backups, and inaccessible flash blocks are not erased.","ডিপ ও অ্যাডভান্সডে লেখার ধাপ আলাদা, নিরাপত্তার নিশ্চয়তা নয়। এটি ফাইল ক্লিনার, ফ্যাক্টরি রিসেট বা সার্টিফায়েড ইরেজ নয়। ট্র্যাশ, ব্যাকআপ ও অপ্রবেশযোগ্য ফ্ল্যাশ ব্লক মুছবে না।"),style=MaterialTheme.typography.bodySmall)
            }
            MotionButton(enabled=cleanupOk&&space?.let{FreeSpaceWipePolicy.budget(it.first,it.second)>0}==true,onClick={accepted=false;dialog=true;error=""},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)) {
                Text(tr("Start Secure Wipe","সিকিউর ওয়াইপ শুরু করুন"))
            }
        } else {
            val pct=FreeSpaceWipePolicy.progress(s.written,s.target).coerceAtMost(99)
            Text("$pct% · "+tr("Pass","ধাপ")+" ${s.pass}/${s.passes}",style=MaterialTheme.typography.titleLarge)
            LinearProgressIndicator(progress={pct/100f},modifier=Modifier.fillMaxWidth())
            Text(formatWipeBytes(s.written)+" / "+formatWipeBytes(s.target))
            Text(tr("Writing speed: ","লেখার গতি: ")+String.format(java.util.Locale.getDefault(),"%.1f MB/s",s.bytesPerSecond/(1024.0*1024)))
            if(s.bytesPerSecond>0&&!s.paused) Text(tr("Estimated remaining: ","আনুমানিক বাকি: ")+((s.target-s.written).coerceAtLeast(0)/s.bytesPerSecond/60+1)+tr(" min"," মিনিট"),style=MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
                MotionOutlinedButton(onClick={FreeSpaceWipeService.control(c,true)}) { Text(if(s.paused)tr("Resume","চালু করুন") else tr("Pause","বিরতি")) }
                MotionOutlinedButton(onClick={FreeSpaceWipeService.control(c,false)}) { Text(tr("Stop","বন্ধ করুন")) }
            }
            Text(tr("Keep notification access enabled. Your phone may run slower during the operation.","নোটিফিকেশন চালু রাখুন। কাজ চলার সময় ফোন সাময়িকভাবে ধীর হতে পারে।"))
        }
        if(!s.active && !cleanupOk && space!=null) Text(tr("Temporary file cleanup is unavailable. Reopen this page before starting.","অস্থায়ী ফাইল পরিষ্কার করা যায়নি। শুরু করার আগে পেজটি আবার খুলুন।"),color=MaterialTheme.colorScheme.error)
        if(!s.active && s.outcome!="idle") Text(outcomeText(s.outcome,bn)+" · "+formatWipeBytes(s.written))
        if(error.isNotBlank()) Text(error,color=MaterialTheme.colorScheme.error)
        Text(tr("Private · Offline · Existing file protection","ব্যক্তিগত · অফলাইন · বর্তমান ফাইল সুরক্ষা"),style=MaterialTheme.typography.bodySmall)
    }
    if(dialog) AlertDialog(onDismissRequest={dialog=false;accepted=false},
        title={Text(tr("Important Notice","গুরুত্বপূর্ণ সতর্কবার্তা"))},
        text={Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(10.dp)){
            Text(tr("Your phone may temporarily become slower and warmer during this process. Battery use may increase, and the operation may take considerable time.","এই প্রক্রিয়া চলাকালীন আপনার ফোন সাময়িকভাবে ধীর ও গরম হতে পারে। ব্যাটারি খরচ বাড়তে পারে এবং অনেক সময় লাগতে পারে।"))
            Text(tr("Your existing files will not be deleted by this tool. Only safely available unused space is targeted.","এই টুল আপনার বর্তমান কোনো ফাইল মুছবে না। শুধুমাত্র নিরাপদ খালি স্টোরেজে লেখা হবে।"))
            Text(tr("Modern flash storage prevents guaranteed physical erasure. This is not a certified secure erase.","আধুনিক ফ্ল্যাশ স্টোরেজে শতভাগ ফিজিক্যাল ইরেজের নিশ্চয়তা নেই। এটি সার্টিফায়েড সিকিউর ইরেজ নয়।"))
            Row(verticalAlignment=Alignment.CenterVertically){
                MotionCheckbox(checked=accepted,onCheckedChange={accepted=it})
                Text(tr("I have read and understood the notice and agree to continue.","আমি সতর্কবার্তাটি পড়েছি, বুঝেছি এবং সম্মতি দিচ্ছি।"))
            }
        }},
        dismissButton={MotionTextButton(onClick={dialog=false;accepted=false}){Text(tr("Cancel","বাতিল"))}},
        confirmButton={MotionButton(enabled=accepted,onClick={
            dialog=false;accepted=false
            FreeSpaceWipeService.prepareChannel(c)
            if(!FreeSpaceWipeService.notificationReady(c)){
                error=tr("Enable notifications, then start again.","নোটিফিকেশন চালু করে আবার শুরু করুন।")
                if(Build.VERSION.SDK_INT>=33 && c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
                    permission.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else runCatching{FreeSpaceWipeService.start(c,passes)}.onFailure{error=tr("Unable to start safely.","নিরাপদে শুরু করা যায়নি।")}
        }){Text(tr("Accept & Start","সম্মতি দিয়ে শুরু"))}})
}
