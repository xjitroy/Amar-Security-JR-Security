package `in`.amar.security

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** Supplemental existing-report review. No uploads, bundled keys or automated reputation verdicts. */
@Composable internal fun VirusTotalReview(apps:List<AppEntry>?){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var query by remember{mutableStateOf("")}
    var picked by remember{mutableStateOf<AppEntry?>(null)}
    var hash by remember{mutableStateOf<String?>(null)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    val visible=remember(apps,query){apps.orEmpty().filter{it.signatureSha256!=null&&(it.label.contains(query,true)||it.packageName.contains(query,true))}}
    Column(Modifier.fillMaxSize(),verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text(tr("VirusTotal file report","VirusTotal ফাইল রিপোর্ট"),style=MaterialTheme.typography.titleLarge)
        Text(tr("Choose an app. Its base APK SHA-256 is calculated locally. Only the hash is sent when you open the existing report. Split APKs and unknown reports are not certified safe.","অ্যাপ বাছুন। মূল APK-এর SHA-256 ফোনেই তৈরি হবে। রিপোর্ট খুললে শুধু hash পাঠানো হবে। Split APK বা অজানা রিপোর্টকে নিরাপদ বলা যাবে না।"),style=MaterialTheme.typography.bodySmall)
        OutlinedTextField(query,{query=it},enabled=!busy,singleLine=true,label={Text(tr("Search installed apps","ইনস্টল করা অ্যাপ খুঁজুন"))},modifier=Modifier.fillMaxWidth())
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,color=MaterialTheme.colorScheme.error)
        LazyColumn(Modifier.weight(1f)){
            items(visible,key={it.packageName}){a->
                OutlinedButton(onClick={
                    picked=a;hash=null;message="";busy=true
                    scope.launch{
                        try{hash=installedApkHash(c,a);if(hash==null){message=tr("APK hash unavailable","APK hash পাওয়া যায়নি");picked=null}}
                        catch(e:CancellationException){throw e}
                        finally{busy=false}
                    }
                },enabled=!busy,modifier=Modifier.fillMaxWidth().heightIn(min=48.dp),contentPadding=PaddingValues(12.dp)){
                    Column(Modifier.fillMaxWidth()){
                        Text(a.label)
                        Text(a.packageName,style=MaterialTheme.typography.labelSmall)
                    }
                }
                Spacer(Modifier.height(4.dp))
            }
        }
    }
    val report=hash
    val app=picked
    if(report!=null&&app!=null)AlertDialog(onDismissRequest={hash=null;picked=null},title={Text(app.label)},
        text={Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text("SHA-256")
            Text(report,style=MaterialTheme.typography.bodySmall)
            Text(tr("Opening VirusTotal shares this hash with the service. Existing detections need review; an absent or clean report is not a safety guarantee.","VirusTotal খুললে hash তাদের কাছে যাবে। রিপোর্ট যাচাই করুন; রিপোর্ট না থাকলে বা clean হলেও নিরাপত্তা নিশ্চিত নয়।"),style=MaterialTheme.typography.bodySmall)
            TextButton(onClick={c.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("APK SHA-256",report))}){Text(tr("Copy hash","Hash কপি করুন"))}
        }},
        confirmButton={TextButton(onClick={
            runCatching{c.startActivity(Intent(Intent.ACTION_VIEW,Uri.parse("https://www.virustotal.com/gui/file/"+report)))}.onFailure{message=tr("Browser unavailable","ব্রাউজার পাওয়া যায়নি")}
            hash=null;picked=null
        }){Text(tr("Open VirusTotal","VirusTotal খুলুন"))}},
        dismissButton={TextButton(onClick={hash=null;picked=null}){Text(tr("Cancel","বাতিল"))}})
}
