package `in`.amar.security

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal fun openThreatDataSettings(c:Context,a:AppEntry):Boolean {
    // Public package-specific exemption page is not the background-data
    // deny switch. App details is the reliable per-app fallback.
    return openAppSettings(c,a,false)
}
@Composable internal fun ThreatDataActions(f:SimpleFinding,a:AppEntry,bn:Boolean,onNetwork:(()->Unit)?){
    if(!ThreatDataEligibility.relevant(f))return
    val c=LocalContext.current
    fun tr(e:String,b:String)=if(bn)b else e
    val scope=rememberCoroutineScope()
    val store=remember(c){SimplePolicyStore(c)}
    var busy by remember(a.packageName,a.lastUpdated){mutableStateOf(false)}
    var confirm by remember(a.packageName,a.lastUpdated){mutableStateOf(false)}
    var restore by remember(a.packageName,a.lastUpdated){mutableStateOf<SimpleRecord?>(null)}
    var message by remember(a.packageName,a.lastUpdated){mutableStateOf("")}
    var saved by remember(a.packageName,a.lastUpdated){mutableStateOf<SimpleRecord?>(null)}
    var direct by remember(a.packageName,a.lastUpdated){mutableStateOf(false)}
    LaunchedEffect(a.packageName,a.lastUpdated){
        withContext(Dispatchers.IO){
            direct=ThreatDataEligibility.allowed(c,a)
            saved=runCatching{store.record(a,1)}.getOrNull()
        }
    }
    fun settings(){
        scope.launch{
            busy=true
            try{
                if(withContext(Dispatchers.IO){verifiedApkPaths(c,a)!=null}){
                    message=if(openThreatDataSettings(c,a))tr("Open Mobile data / Data usage in this app's Android settings.","এই অ্যাপের Android সেটিংসে Mobile data / Data usage খুলুন।")else tr("App settings unavailable","অ্যাপ সেটিংস অনুপলব্ধ")
                }else message=tr("App identity changed; scan again","অ্যাপ বদলেছে; আবার স্ক্যান করুন")
            }finally{busy=false}
        }
    }
    Text(tr("Restrict network access","নেটওয়ার্ক অ্যাক্সেস সীমিত করুন"),style=MaterialTheme.typography.titleSmall)
    if(a.system&&!direct)Text(tr("Protected or unverified system role. No direct policy write. Review native settings without disabling essential services.","সুরক্ষিত বা যাচাই না হওয়া সিস্টেম ভূমিকা। সরাসরি পরিবর্তন নয়। জরুরি পরিষেবা বন্ধ না করে Android সেটিংস দেখুন।"),style=MaterialTheme.typography.bodySmall)
    MotionOutlinedButton(enabled=!busy,onClick={
        if(!direct||ShizukuSetup.state(c)!=ShizukuState.READY)settings()else confirm=true
    },modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Restrict background data","ব্যাকগ্রাউন্ড ডেটা বন্ধ করুন"))}
    if(saved!=null)MotionTextButton(enabled=!busy,onClick={restore=saved}){Text(tr("Restore previous data policy","আগের ডেটা পলিসি ফেরান"))}
    MotionTextButton(enabled=!busy,onClick={settings()}){Text(tr("App info / data & permissions","অ্যাপ তথ্য / ডেটা ও অনুমতি"))}
    ThreatIsolationPanel(a,bn,direct)
    if(onNetwork!=null)MotionTextButton(onClick=onNetwork){Text(tr("Review network firewall","নেটওয়ার্ক ফায়ারওয়াল দেখুন"))}
    Text(tr("Direct control requires authorized Shizuku and verified eligibility. It restricts metered background data, not all Wi-Fi or foreground traffic. If unsupported, Android app info opens. Only the selected app is changed.","সরাসরি নিয়ন্ত্রণে অনুমোদিত Shizuku ও যাচাইকৃত যোগ্যতা প্রয়োজন। এটি মিটারড ব্যাকগ্রাউন্ড ডেটা সীমিত করে, সব Wi-Fi বা foreground ট্রাফিক নয়। অসমর্থিত হলে Android app info খুলবে। শুধু নির্বাচিত অ্যাপ বদলাবে।"),style=MaterialTheme.typography.bodySmall)
    if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
    if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text(tr("Restrict "+a.label+"?",a.label+"-এর ডেটা সীমিত করবেন?"))},
        text={Text(tr("Restrict metered background data only. Sync and notifications may be affected. Original policy is recorded for recovery. Essential or shared-UID system apps are rejected.","শুধু মিটারড ব্যাকগ্রাউন্ড ডেটা সীমিত হবে। সিঙ্ক ও নোটিফিকেশন প্রভাবিত হতে পারে। আগের পলিসি ফেরানোর জন্য রাখা হবে। জরুরি বা shared-UID system app বাদ থাকবে।"))},
        confirmButton={TextButton(onClick={
            confirm=false;busy=true
            scope.launch{
                var fallback=false
                try{
                    val outcome=withContext(Dispatchers.IO){
                        if(!ThreatDataEligibility.allowed(c,a))"REJECTED"
                        else when(val before=store.current(a,1)){
                            null->"UNSUPPORTED"
                            "blocked"->"ALREADY"
                            else->store.change(a,1,before,"blocked")
                        }
                    }
                    saved=withContext(Dispatchers.IO){runCatching{store.record(a,1)}.getOrNull()}
                    message=when(outcome){
                        "VERIFIED","ALREADY"->tr("Metered background data deny-list verified.","মিটারড ব্যাকগ্রাউন্ড ডেটা deny-list যাচাই হয়েছে।")
                        "RECOVERY","UNCERTAIN"->tr("Change not verified. Review or restore recorded policy before trying again.","পরিবর্তন নিশ্চিত নয়। আবার চেষ্টা করার আগে সংরক্ষিত পলিসি যাচাই বা ফেরান।")
                        else->{fallback=true;tr("Direct change unsupported; open Android settings.","সরাসরি পরিবর্তন অসমর্থিত; Android সেটিংস খুলুন।")}
                    }
                }catch(e:kotlinx.coroutines.CancellationException){throw e}
                catch(_:Exception){message=tr("Policy unavailable; check saved recovery before retrying.","পলিসি অনুপলব্ধ; আবার চেষ্টা করার আগে recovery দেখুন।")}
                finally{busy=false}
                if(fallback)settings()
            }
        }){Text(tr("Confirm","নিশ্চিত করুন"))}},dismissButton={TextButton(onClick={confirm=false}){Text(tr("Cancel","বাতিল"))}})
    restore?.let{r->AlertDialog(onDismissRequest={restore=null},title={Text(tr("Restore previous data policy?","আগের ডেটা পলিসি ফেরাবেন?"))},
        text={Text(tr("Restore only if the installed identity and current policy match the saved record.","ইনস্টল করা পরিচয় ও বর্তমান পলিসি রেকর্ডের সঙ্গে মিললেই ফেরানো হবে।"))},
        confirmButton={TextButton(onClick={
            restore=null;busy=true
            scope.launch{
                try{
                    val outcome=withContext(Dispatchers.IO){store.restore(a,1,r.json().toString())}
                    saved=withContext(Dispatchers.IO){runCatching{store.record(a,1)}.getOrNull()}
                    message=if(outcome=="VERIFIED")tr("Previous policy restored","আগের পলিসি ফেরানো হয়েছে")else tr("Restore not verified; recovery retained","ফেরানো নিশ্চিত নয়; recovery রাখা হয়েছে")
                }catch(e:kotlinx.coroutines.CancellationException){throw e}
                catch(_:Exception){message=tr("Restore unavailable","ফেরানো যায়নি")}
                finally{busy=false}
            }
        }){Text(tr("Restore","ফেরান"))}},dismissButton={TextButton(onClick={restore=null}){Text(tr("Cancel","বাতিল"))}})}
}
