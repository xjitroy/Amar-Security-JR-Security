package `in`.amar.security

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable internal fun SecurityAlertsPanel(requested:String?,apps:List<AppEntry>?,onNetwork:()->Unit,onScan:()->Unit,onTrusted:()->Unit){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val rev by SecurityAlerts.revision.collectAsState()
    var rows by remember{mutableStateOf<List<SecurityAlert>>(emptyList())}
    val trustRev by TrustedFindings.revision.collectAsState()
    LaunchedEffect(rev,trustRev,requested){rows=withContext(Dispatchers.IO){SecurityAlerts.records(c)}}
    val ordered=remember(rows,requested){rows.sortedByDescending{it.id==requested}}
    LazyColumn(verticalArrangement=Arrangement.spacedBy(10.dp),contentPadding=PaddingValues(vertical=12.dp)){
        item{
            Text(tr("Security alerts","সিকিউরিটি সতর্কতা"),style=MaterialTheme.typography.titleLarge)
            Text(tr("Recorded findings, not proof of infection. A repeated unchanged finding is suppressed for 24 hours. Alerts may be delayed by Android or disabled by notification settings.","শনাক্ত তথ্য, সংক্রমণের চূড়ান্ত প্রমাণ নয়। একই অপরিবর্তিত সতর্কতা ২৪ ঘণ্টা পুনরাবৃত্তি হয় না। Android বা নোটিফিকেশন সেটিংসের কারণে দেরি হতে পারে।"),style=MaterialTheme.typography.bodySmall)
            if(rows.isEmpty())Text(tr("No stored alerts","সংরক্ষিত সতর্কতা নেই"))
            if(requested!=null&&rows.none{it.id==requested})Text(tr("The original alert is no longer stored. Run a fresh scan.","মূল সতর্কতা আর সংরক্ষিত নেই। নতুন স্ক্যান করুন।"))
            MotionTextButton(onClick=onTrusted){Text(tr("Trusted apps","বিশ্বস্ত অ্যাপ"))}
            MotionOutlinedButton(onClick=onScan,modifier=Modifier.fillMaxWidth()){Text(tr("Open Smart Security","স্মার্ট সিকিউরিটি খুলুন"))}
        }
        items(ordered,key={it.id}){r->
            OutlinedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
                Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                    Text(if(r.category==SystemThreatPolicy.SYSTEM_MATCH)tr("System app · threat evidence","সিস্টেম অ্যাপ · থ্রেটের প্রমাণ")else if(r.danger)tr("Threat detected · review now","থ্রেট শনাক্ত · এখন যাচাই করুন") else tr("Security review","সিকিউরিটি যাচাই"),color=if(r.danger)MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,style=MaterialTheme.typography.titleMedium)
                    Text(r.label,style=MaterialTheme.typography.titleLarge)
                    Text(r.category)
                    Text(r.detail)
                    Text(java.text.DateFormat.getDateTimeInstance().format(java.util.Date(r.time)),style=MaterialTheme.typography.bodySmall)
                    val app=apps?.firstOrNull{it.packageName==r.pkg&&it.uid==r.uid&&it.signatureSha256==r.signer&&it.lastUpdated==r.updated}
                    if(app!=null)FindingActions(SimpleFinding(r.key,r.label,r.detail,app,r.category),app,bn,onNetwork=onNetwork)
                    else if(r.pkg!=null)Text(tr("Current app identity not verified. Refresh the scan before taking action.","বর্তমান অ্যাপের পরিচয় যাচাই হয়নি। অ্যাকশনের আগে স্ক্যান করুন।"),style=MaterialTheme.typography.bodySmall)
                    else if((r.key.startsWith("vpn:")||r.key.startsWith("network:")))MotionOutlinedButton(onClick=onNetwork){Text(tr("Review network security","নেটওয়ার্ক সিকিউরিটি যাচাই"))}
                    else MotionOutlinedButton(onClick={runCatching{c.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))}}){Text(tr("Review device security","ডিভাইস সিকিউরিটি যাচাই"))}
                }
            }
        }
    }
}
