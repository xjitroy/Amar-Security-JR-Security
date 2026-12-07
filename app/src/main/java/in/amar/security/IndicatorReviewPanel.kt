package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext
import org.json.JSONArray
import org.json.JSONObject

private fun digest(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes).joinToString(""){"%02x".format(it.toInt() and 255)}
internal suspend fun readIndicatorFile(c:Context,uri:Uri,expected:String):String{
    require(uri.scheme=="content"&&expected.matches(Regex("[0-9a-fA-F]{64}")))
    val out=ByteArrayOutputStream()
    (c.contentResolver.openInputStream(uri) ?: error("File unavailable")).use{input->
        val b=ByteArray(8192)
        while(true){
            coroutineContext.ensureActive()
            val n=input.read(b);if(n<0)break
            check(out.size()+n<=524288)
            out.write(b,0,n)
        }
    }
    val bytes=out.toByteArray()
    check(digest(bytes).equals(expected,ignoreCase=true))
    return Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
}
@Suppress("DEPRECATION")
private fun packageEvidence(c:Context,app:AppEntry):String{
    val pm=c.packageManager
    fun identity():android.content.pm.PackageInfo{
        val p=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
        check(currentUser(app.uid)&&app.signatureSha256!=null&&p.applicationInfo?.uid==app.uid&&
            p.lastUpdateTime==app.lastUpdated&&signingDigest(p)==app.signatureSha256)
        return p
    }
    val p=identity()
    val signer=p.signingInfo?.apkContentsSigners?.singleOrNull() ?: error("Single current signer required")
    val components=inspectApp(c,app.packageName).components ?: error("Component evidence unavailable")
    check(components.size<=2000)
    identity()
    val session=DiscardEvidence.forApp(app.packageName)
    val udpIps=UdpEvidence.state.value?.takeIf{it.target==app.packageName}?.endpointReview.orEmpty().map{it.address}
    val observedIps=(session.ips.map{it.ip}+udpIps).distinct().filter{NativeCore.numericHostRoute(it)!=null}.take(128)
    return JSONObject().put("signer",digest(signer.toByteArray())).put("components",JSONArray(components.map{it.name}.distinct()))
        .put("ips",JSONArray(observedIps))
        .put("domains",JSONArray(session.dns.map{it.name})).toString()
}
@Composable internal fun IndicatorReviewPanel(app:AppEntry){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    var expected by remember{mutableStateOf("")}
    var result by remember{mutableStateOf<JSONObject?>(null)}
    var message by remember{mutableStateOf("")}
    var busy by remember{mutableStateOf(false)}
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()){uri->
        if(uri!=null&&!busy){
            val hash=expected.trim()
            busy=true;result=null
            scope.launch{
                try{
                    result=withContext(Dispatchers.IO){
                        val raw=readIndicatorFile(c,uri,hash)
                        val evidence=packageEvidence(c,app)
                        val matched=NativeCore.matchIndicators(raw,evidence,System.currentTimeMillis()) ?: error("Invalid list")
                        JSONObject(matched)
                    }
                    message="Exact fingerprint comparison finished"
                }catch(e:kotlinx.coroutines.CancellationException){throw e}
                catch(_:Exception){message="List expired, invalid, too large, checksum mismatch or package evidence unavailable"}
                finally{busy=false}
            }
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Offline indicator review",style=MaterialTheme.typography.titleMedium)
        Text("Use a JSON list from a trusted source with independently obtained SHA-256. No list is bundled. Exact signing certificate, declared component or currently sampled blocked IP, opt-in DNS question or selected-host UDP endpoint matches are leads for manual review, not proof of malicious behavior. The list is not retained.",style=MaterialTheme.typography.bodySmall)
        OutlinedTextField(value=expected,onValueChange={expected=it.take(64);result=null},enabled=!busy,singleLine=true,label={Text("Expected list SHA-256")})
        OutlinedButton(enabled=!busy&&expected.trim().matches(Regex("[0-9a-fA-F]{64}")),onClick={picker.launch(arrayOf("application/json","application/octet-stream"))}){Text("Select and compare local list")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        result?.let{r->
            Text("List source (self-reported): "+r.optString("source"),style=MaterialTheme.typography.bodySmall)
            Text("Version: "+r.optString("version")+" · License: "+r.optString("license"),style=MaterialTheme.typography.bodySmall)
            val matches=r.getJSONArray("matches")
            Text("${matches.length()} exact matches in supplied list")
            for(i in 0 until minOf(matches.length(),50)){
                val row=matches.getJSONObject(i)
                Text(row.getString("kind")+" · "+row.getString("label"),style=MaterialTheme.typography.bodySmall)
            }
            val countries=r.optJSONArray("country_results")
            if(countries!=null&&countries.length()>0){
                Text("Offline IP country lookup",style=MaterialTheme.typography.titleSmall)
                for(i in 0 until minOf(countries.length(),50)){
                    val entry=countries.getJSONObject(i)
                    Text(entry.getString("ip")+" · "+entry.getString("country_code")+" · /"+entry.getInt("prefix_length"),style=MaterialTheme.typography.bodySmall)
                }
                Text("Country codes are from the supplied range list, not a precise location or proof of server ownership. Unmatched IPs remain unknown.",style=MaterialTheme.typography.bodySmall)
            }
            Text("IP and domain matching uses optional blocked-packet samples and selected-host UDP socket observations. Neither proves a remote connection succeeded; no live reputation feed is bundled. No match does not mean safe. Component lists do not cover all SDK code; source claims are not authenticated by a checksum alone.",style=MaterialTheme.typography.bodySmall)
        }
        TextButton(enabled=!busy,onClick={result=null;expected="";message="Review cleared"}){Text("Clear review")}
        if(message.isNotBlank())Text(message)
    }
}
