package `in`.amar.security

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
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun TrustedAppsPanel(apps:List<AppEntry>?,onScan:()->Unit){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val rev by TrustedFindings.revision.collectAsState()
    var rows by remember{mutableStateOf<List<TrustedFinding>>(emptyList())}
    var pending by remember{mutableStateOf<TrustedFinding?>(null)}
    var message by remember{mutableStateOf("")}
    val scope=rememberCoroutineScope()
    LaunchedEffect(rev){rows=withContext(Dispatchers.IO){TrustedFindings.records(c)}}
    LazyColumn(verticalArrangement=Arrangement.spacedBy(10.dp),contentPadding=PaddingValues(vertical=12.dp)){
        item{
            Text(tr("Trusted apps","বিশ্বস্ত অ্যাপ"),style=MaterialTheme.typography.titleLarge)
            Text(tr("User-marked non-threat findings, not antivirus approval. App updates or other detection types are still reviewed. Network threats without a verified app identity cannot be exempted here.","নিজে চিহ্নিত নন-থ্রেট ফলাফল, অ্যান্টিভাইরাসের অনুমোদন নয়। অ্যাপ আপডেট বা অন্য ধরনের শনাক্তকরণ আবার যাচাই হয়। নিশ্চিত অ্যাপ পরিচয় ছাড়া নেটওয়ার্ক থ্রেট এখানে বাদ দেওয়া যায় না।"),style=MaterialTheme.typography.bodySmall)
            Text(tr("Saved acknowledgements: ","সংরক্ষিত স্বীকৃতি: ")+rows.size)
            if(rows.isEmpty())Text(tr("No apps marked as non-threat","নন-থ্রেট চিহ্নিত অ্যাপ নেই"))
            if(message.isNotBlank())Text(message)
            MotionOutlinedButton(onClick=onScan,modifier=Modifier.fillMaxWidth()){Text(tr("Run security scan","সিকিউরিটি স্ক্যান করুন"))}
        }
        items(rows,key={it.id}){r->
            val app=apps?.firstOrNull{TrustIdentity.of(it)==r.identity}
            OutlinedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
                Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                    Text(app?.label?:r.label,style=MaterialTheme.typography.titleMedium)
                    Text(r.identity.pkg,style=MaterialTheme.typography.bodySmall)
                    Text(if(app!=null)tr("User-marked non-threat","ব্যবহারকারীর চিহ্নিত নন-থ্রেট")else tr("Identity changed or unavailable · exemption inactive for new version","পরিচয় বদলেছে বা অনুপলব্ধ · নতুন সংস্করণে ছাড় নেই"),color=MaterialTheme.colorScheme.primary,style=MaterialTheme.typography.labelMedium)
                    Text(r.detail,style=MaterialTheme.typography.bodySmall)
                    Text(java.text.DateFormat.getDateTimeInstance().format(java.util.Date(r.marked)),style=MaterialTheme.typography.bodySmall)
                    if(app!=null)FindingActions(SimpleFinding(r.key,r.label,r.detail,app,r.category),app,bn,allowTrust=false)
                    MotionOutlinedButton(onClick={pending=r},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Restore detection","আবার থ্রেট যাচাইয়ে ফেরান"))}
                }
            }
        }
    }
    pending?.let{r->
        AlertDialog(onDismissRequest={pending=null},title={Text(tr("Restore normal detection?","স্বাভাবিক শনাক্তকরণ ফেরাবেন?"))},text={Text(tr("The next scan can show and notify this finding again. No app setting or file will change.","পরবর্তী স্ক্যানে এই ফলাফল আবার দেখাতে ও নোটিফাই করতে পারে। কোনো অ্যাপ সেটিংস বা ফাইল বদলাবে না।"))},confirmButton={TextButton(onClick={
            pending=null
            scope.launch{message=if(withContext(Dispatchers.IO){TrustedFindings.restore(c,r.id)})tr("Detection restored. Run a fresh scan.","শনাক্তকরণ ফিরেছে। নতুন স্ক্যান করুন।")else tr("Could not restore","ফেরানো যায়নি")}
        }){Text(tr("Restore","ফেরান"))}},dismissButton={TextButton(onClick={pending=null}){Text(tr("Cancel","বাতিল"))}})
    }
}
