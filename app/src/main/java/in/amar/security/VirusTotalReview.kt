package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*

@Composable internal fun VirusTotalReview(apps:List<AppEntry>?){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var key by remember{mutableStateOf("")}
    var consent by remember{mutableStateOf(false)}
    var results by remember{mutableStateOf<List<VtAppResult>>(emptyList())}
    var job by remember{mutableStateOf<Job?>(null)}
    var total by remember{mutableIntStateOf(0)}
    var message by remember{mutableStateOf("")}
    Column(Modifier.fillMaxSize(),verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text(tr("VirusTotal reputation review","VirusTotal রিপোর্ট যাচাই"),style=MaterialTheme.typography.titleLarge)
        Text(tr("Supplemental existing-report lookup. Authorized API access required. Public API cannot replace antivirus or be used commercially. Only base and split APK hashes are sent; no files uploaded.","সহায়ক রিপোর্ট যাচাই। অনুমোদিত API দরকার। Public API অ্যান্টিভাইরাসের বিকল্প বা বাণিজ্যিক কাজে ব্যবহারযোগ্য নয়। শুধু মূল ও split APK hash পাঠানো হয়।"),style=MaterialTheme.typography.bodySmall)
        OutlinedTextField(key,{key=it.take(256)},enabled=job==null,singleLine=true,visualTransformation=PasswordVisualTransformation(),label={Text(tr("Authorized API key (session only)","অনুমোদিত API key (শুধু এই সেশন)"))},modifier=Modifier.fillMaxWidth())
        Row(verticalAlignment=Alignment.CenterVertically){
            MotionCheckbox(checked=consent,onCheckedChange={consent=it},enabled=job==null)
            Text(tr("I have authorized access for this use and consent to sharing APK hashes.","এই ব্যবহারের অনুমোদন আছে এবং APK hash পাঠাতে সম্মত।"),style=MaterialTheme.typography.bodySmall)
        }
        MotionButton(enabled=job==null&&consent&&key.length in 16..256&&apps!=null,onClick={
            val targets=apps.orEmpty().toList();val credential=key
            results=emptyList();total=targets.size;message=""
            job=scope.launch{
                try{
                    scanVtReports(c,targets,credential){r->withContext(Dispatchers.Main.immediate){results=results+r}}
                    message=tr("Report review finished","রিপোর্ট যাচাই শেষ")
                }catch(e:CancellationException){message=tr("Stopped; remaining apps unverified","বন্ধ হয়েছে; বাকি অ্যাপ যাচাই হয়নি");throw e}
                catch(e:VtStop){message=e.reason}
                catch(_:Exception){message=tr("Lookup failed; remaining apps unverified","রিপোর্ট পাওয়া যায়নি; বাকি অ্যাপ যাচাই হয়নি")}
                finally{job=null}
            }
        },modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Review all visible apps","সব দৃশ্যমান অ্যাপ যাচাই"))}
        if(job!=null){
            LinearProgressIndicator(progress={if(total>0)results.size.toFloat()/total else 0f},modifier=Modifier.fillMaxWidth())
            MotionTextButton(onClick={job?.cancel()}){Text(tr("Stop","বন্ধ করুন"))}
        }
        if(total>0){
            Text(tr("Reviewed: ","যাচাই: ")+results.size+"/"+total+" · "+tr("Flagged: ","সতর্কতা: ")+results.count{it.flagged>0}+" · "+tr("Incomplete: ","অসম্পূর্ণ: ")+results.count{it.unknown>0})
            Text(tr("Remaining: ","বাকি: ")+(total-results.size)+". "+tr("Existing reports may be old; no detections is not a safety guarantee. Quotas can stop a scan.","রিপোর্ট পুরনো হতে পারে; সতর্কতা না থাকলেও নিরাপত্তা নিশ্চিত নয়। কোটা শেষ হলে যাচাই থামবে।"),style=MaterialTheme.typography.bodySmall)
        }
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
        LazyColumn(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(6.dp)){
            items(results.filter{it.flagged>0||it.unknown>0},key={it.app.packageName}){r->
                OutlinedCard(Modifier.fillMaxWidth()){
                    Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
                        Text(r.app.label,style=MaterialTheme.typography.titleSmall,color=if(r.flagged>0)MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                        Text(r.app.packageName,style=MaterialTheme.typography.labelSmall)
                        Text("Flagged APKs: "+r.flagged+" · Unknown: "+r.unknown+" · Reports: "+r.reviewed+"/"+r.files,style=MaterialTheme.typography.bodySmall)
                        if(r.flagged>0)Text("Highest per-file engine count: malicious "+r.malicious+", suspicious "+r.suspicious+". Review before action.",color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.bodySmall)
                        r.oldest?.let{date->Text(tr("Oldest report: ","পুরনো রিপোর্ট: ")+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(date*1000)),style=MaterialTheme.typography.bodySmall)}
                        MotionTextButton(onClick={openAppSettings(c,r.app,false)}){Text(tr("Review app","অ্যাপ যাচাই"))}
                    }
                }
            }
        }
    }
}
