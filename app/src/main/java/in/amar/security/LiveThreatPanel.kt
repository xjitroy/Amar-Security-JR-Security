package `in`.amar.security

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

@Composable internal fun LiveThreatPanel(){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val state by LiveNetworkThreats.state.collectAsState()
    var expanded by remember{mutableStateOf(false)}
    var checksum by remember{mutableStateOf("")}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    val scope=rememberCoroutineScope()
    val pick=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()){uri->
        if(uri!=null&&!busy){
            busy=true
            scope.launch{
                try{
                    val ok=withContext(Dispatchers.IO){LiveNetworkThreats.install(readIndicatorFile(c,uri,checksum.trim()))}
                    message=if(ok)tr("Trusted list loaded","বিশ্বস্ত তালিকা লোড হয়েছে")else tr("List rejected","তালিকা বাতিল")
                }catch(e:kotlinx.coroutines.CancellationException){throw e}
                catch(_:Exception){message=tr("Invalid, expired or checksum-mismatched list","ভুল, মেয়াদোত্তীর্ণ বা checksum না মেলা তালিকা")}
                finally{busy=false}
            }
        }
    }
    Text(tr("Live threat intelligence","লাইভ থ্রেট ইন্টেলিজেন্স"),style=MaterialTheme.typography.titleMedium)
    Text(if(state.source.isBlank())tr("No live IP/domain indicator list loaded. APK threat scans remain separate.","লাইভ IP/domain তালিকা লোড নেই। APK থ্রেট স্ক্যান আলাদা।")else state.source+" · "+state.version+" · "+state.matched+tr(" observed matches","টি পর্যবেক্ষিত মিল"),style=MaterialTheme.typography.bodySmall)
    if(state.omitted>0)Text(tr("Omitted intelligence samples: ","বাদ পড়া ইন্টেলিজেন্স স্যাম্পল: ")+state.omitted,style=MaterialTheme.typography.bodySmall)
    MotionTextButton(onClick={expanded=!expanded}){Text(if(expanded)tr("Hide threat list settings","থ্রেট তালিকার সেটিংস লুকান") else tr("Threat list settings","থ্রেট তালিকার সেটিংস"))}
    if(expanded){
        Text(tr("Import a trusted unexpired JSON indicator/GeoIP list with its independently verified SHA-256. Exact IP/domain observations trigger alerts; a country alone is not malicious. No automatic reputation service is bundled yet.","বিশ্বস্ত ও মেয়াদ না ফুরানো JSON indicator/GeoIP তালিকা যাচাইকৃত SHA-256 সহ দিন। IP/domain মিললে সতর্কতা হবে; দেশ একা ক্ষতিকর প্রমাণ নয়। স্বয়ংক্রিয় reputation service এখনও নেই।"),style=MaterialTheme.typography.bodySmall)
        OutlinedTextField(value=checksum,onValueChange={checksum=it.take(64)},enabled=!busy,singleLine=true,modifier=Modifier.fillMaxWidth(),label={Text("SHA-256")})
        MotionOutlinedButton(enabled=!busy&&checksum.trim().matches(Regex("[0-9a-fA-F]{64}")),onClick={pick.launch(arrayOf("application/json","application/octet-stream"))}){Text(tr("Import threat list","থ্রেট তালিকা আমদানি"))}
        MotionTextButton(enabled=!busy,onClick={LiveNetworkThreats.clear();message=""}){Text(tr("Clear threat list","থ্রেট তালিকা মুছুন"))}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
}
