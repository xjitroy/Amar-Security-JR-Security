package `in`.amar.security

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

internal object CriticalAlertPreferences{
    fun enabled(c:Context)=c.getSharedPreferences("security_alert_display",Context.MODE_PRIVATE).getBoolean("spotlight",true)
    fun set(c:Context,value:Boolean){c.getSharedPreferences("security_alert_display",Context.MODE_PRIVATE).edit().putBoolean("spotlight",value).apply()}
    // Geography, missing lock, battery, old OS, and heuristics are not spotlight events.
    fun eligible(key:String)=key.endsWith(":offline-ioc")||key.endsWith(":yara-ioc")||key.startsWith("network:indicator:")
}
@Composable internal fun CriticalAlertSettings(){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    var enabled by remember{mutableStateOf(CriticalAlertPreferences.enabled(c))}
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        Row(verticalAlignment=Alignment.CenterVertically){
            Text(if(bn)"গুরুত্বপূর্ণ থ্রেট · ১০ সেকেন্ডের স্পটলাইট" else "Critical threat spotlight · 10 seconds",modifier=Modifier.weight(1f))
            Switch(checked=enabled,onCheckedChange={enabled=it;CriticalAlertPreferences.set(c,it)})
        }
        Text(if(bn)"শুধু পরিচিত APK/ম্যালওয়্যার প্যাটার্ন বা ক্ষতিকর IP/domain তালিকার মিল। ফোনের Island সমর্থন করলে সেখানে দেখাতে পারে; নইলে Android heads-up সতর্কতা। ১০ সেকেন্ডের সাময়িক নোটিফিকেশন শেষ হলেও বিস্তারিত সতর্কতা নোটিফিকেশনে থাকবে। ফোনই আসল পপআপ সময় ও অবস্থান নির্ধারণ করে। এটি বন্ধ করলেও সাধারণ থ্রেট সতর্কতা থাকবে।" else "Only known APK/pattern or threat IP/domain indicator matches. Compatible system Island surfaces may display it; otherwise Android heads-up. The temporary notification expires after ten seconds; the detailed alert remains. Actual popup placement and duration are controlled by the phone. Turning this off keeps ordinary threat alerts.",style=MaterialTheme.typography.bodySmall)
    }
}
