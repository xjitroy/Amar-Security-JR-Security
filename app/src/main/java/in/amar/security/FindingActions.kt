package `in`.amar.security

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun FindingActions(f:SimpleFinding,a:AppEntry,bn:Boolean,allowTrust:Boolean=true,onNetwork:(()->Unit)?=null){
    val c=LocalContext.current
    fun tr(en:String,b:String)=if(bn)b else en
    val scope=rememberCoroutineScope()
    val dangerous=SystemThreatPolicy.malwareKey(f.key)
    var eligible by remember(a.packageName,a.lastUpdated){mutableStateOf(false)}
    var confirm by remember{mutableStateOf(false)}
    var confirmTrust by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    var busy by remember{mutableStateOf(false)}
    val result=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){
        message=tr("Android removal request returned. Refresh the scan to verify.","Android-এর অপসারণ অনুরোধ শেষ হয়েছে। যাচাই করতে স্ক্যান রিফ্রেশ করুন।")
        eligible=false
    }
    LaunchedEffect(a.packageName,a.lastUpdated,dangerous){
        if(dangerous&&!a.system)eligible=withContext(Dispatchers.IO){firewallEligible(c,a)}
    }
    Text(when(f.category){
        "Battery drain","Background activity"->tr("Review battery restrictions in Android app settings.","Android অ্যাপ সেটিংসে ব্যাটারি রেস্ট্রিকশন দেখুন।")
        "Background data"->tr("Review mobile data permissions and restrict unnecessary background use.","মোবাইল ডেটা অনুমতি ও অপ্রয়োজনীয় ব্যাকগ্রাউন্ড ব্যবহার সীমিত করুন।")
        "Notifications"->tr("Disable unnecessary notifications in app settings.","অপ্রয়োজনীয় নোটিফিকেশন বন্ধ করুন।")
        else->if(dangerous&&a.system)tr("System app — full uninstall unavailable. Review Android app settings; disable only if Android permits and the app is nonessential. Endpoint firewall can block confirmed destinations, not this entire protected app.","সিস্টেম অ্যাপ — সম্পূর্ণ অপসারণ উপলব্ধ নয়। Android অ্যাপ সেটিংস দেখুন; সিস্টেম অনুমতি দিলে এবং অ্যাপটি জরুরি না হলে তবেই Disable করুন। নির্দিষ্ট এন্ডপয়েন্ট ব্লক করা যায়, পুরো সুরক্ষিত অ্যাপ নয়।")else if(dangerous)tr("Avoid opening this app until reviewed. A known sample match warrants checking the publisher and removing it if unwanted.","যাচাই না করা পর্যন্ত অ্যাপটি খুলবেন না। প্রকাশক যাচাই করুন; অপ্রয়োজনীয় হলে সরান।")else tr("Review permissions, publisher and expected behavior before taking action.","অ্যাকশন নেওয়ার আগে অনুমতি, প্রকাশক ও স্বাভাবিক কার্যকলাপ যাচাই করুন।")
    },style=MaterialTheme.typography.bodySmall)
    MotionTextButton(enabled=!busy,onClick={
        busy=true
        scope.launch{
            try{
                if(withContext(Dispatchers.IO){verifiedApkPaths(c,a)!=null}){
                    if(!openAppSettings(c,a,f.category=="Notifications"))message=tr("Settings unavailable","সেটিংস পাওয়া যায়নি")
                }else message=tr("App identity changed; scan again","অ্যাপ বদলেছে; আবার স্ক্যান করুন")
            }finally{busy=false}
        }
    },modifier=Modifier.heightIn(min=48.dp)){Text(if(dangerous&&a.system)tr("Open system app settings","সিস্টেম অ্যাপ সেটিংস খুলুন")else tr("Review / protect","যাচাই / সুরক্ষা"))}
    if(dangerous&&a.system&&onNetwork!=null)MotionTextButton(onClick=onNetwork){Text(tr("Review endpoint firewall","এন্ডপয়েন্ট ফায়ারওয়াল দেখুন"))}
    if(dangerous&&!a.system&&eligible)MotionButton(enabled=!busy,onClick={confirm=true},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Request uninstall","অ্যাপ অপসারণ করুন"))}
    if(allowTrust&&SystemThreatPolicy.canAcknowledge(f)&&TrustIdentity.of(a)!=null)MotionTextButton(enabled=!busy,onClick={confirmTrust=true},modifier=Modifier.heightIn(min=48.dp)){Text(tr("Mark as non-threat","নন-থ্রেট হিসেবে চিহ্নিত করুন"))}
    if(confirmTrust)AlertDialog(onDismissRequest={confirmTrust=false},
        title={Text(tr("Mark this detection as non-threat?","এই শনাক্তকরণ নন-থ্রেট হিসেবে চিহ্নিত করবেন?"))},
        text={Text(tr("Only this detection for the current installed app identity will be acknowledged. Scanning continues. New detection types, changed hash sources or app updates can still alert. This does not certify safety or disable firewall protection. You can undo this in Trusted apps.","বর্তমান ইনস্টল করা অ্যাপের এই শনাক্তকরণটিই স্বীকৃত হবে। স্ক্যান চলবে। নতুন ধরনের শনাক্তকরণ, নতুন hash source বা অ্যাপ আপডেটে আবার সতর্কতা আসতে পারে। এতে নিরাপত্তা নিশ্চিত হয় না বা ফায়ারওয়াল বন্ধ হয় না। Trusted apps থেকে ফিরিয়ে নিতে পারবেন।"))},
        confirmButton={TextButton(onClick={
            confirmTrust=false;busy=true
            scope.launch{
                try{
                    val ok=withContext(Dispatchers.IO){
                        if(verifiedApkPaths(c,a)==null)false
                        else TrustedFindings.mark(c,f).also{if(it)SecurityAlerts.clearTrusted(c)}
                    }
                    message=if(ok)tr("Moved to Trusted apps","Trusted apps-এ সরানো হয়েছে")else tr("App changed or trust list is full","অ্যাপ বদলেছে অথবা তালিকা পূর্ণ")
                }finally{busy=false}
            }
        }){Text(tr("Mark as non-threat","নন-থ্রেট চিহ্নিত করুন"))}},dismissButton={TextButton(onClick={confirmTrust=false}){Text(tr("Cancel","বাতিল"))}})
    if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text(tr("Remove "+a.label+"?",a.label+" সরাবেন?"))},text={Text(tr("Android will ask for confirmation. Removing an app may erase its private data. System and protected apps are excluded.","Android নিশ্চিতকরণ চাইবে। অ্যাপ সরালে তার ব্যক্তিগত ডেটা মুছে যেতে পারে। সিস্টেম ও সুরক্ষিত অ্যাপ বাদ থাকবে।"))},confirmButton={TextButton(onClick={
        confirm=false;busy=true
        scope.launch{
            try{
                if(withContext(Dispatchers.IO){firewallEligible(c,a)}){
                    runCatching{result.launch(Intent(Intent.ACTION_DELETE,Uri.fromParts("package",a.packageName,null)).putExtra(Intent.EXTRA_RETURN_RESULT,true))}.onFailure{message=tr("Removal request unavailable","অপসারণ করা যায়নি")}
                }else message=tr("App identity or eligibility changed","অ্যাপের পরিচয় বা যোগ্যতা বদলেছে")
            }finally{busy=false}
        }
    }){Text(tr("Continue","চালিয়ে যান"))}},dismissButton={TextButton(onClick={confirm=false}){Text(tr("Cancel","বাতিল"))}})
}
