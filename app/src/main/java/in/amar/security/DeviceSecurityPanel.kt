package `in`.amar.security

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class DeviceEvidence(val label:String,val value:String)
private fun getBootProperty(name:String):String?{
    if(name !in setOf("ro.boot.verifiedbootstate","ro.boot.vbmeta.device_state","ro.boot.flash.locked","ro.debuggable"))return null
    return runCatching{
        val p=ProcessBuilder("/system/bin/getprop",name).redirectErrorStream(true).start()
        try{
            if(!p.waitFor(1,TimeUnit.SECONDS)||p.exitValue()!=0)return@runCatching null
            p.inputStream.use{input->
                val bytes=ByteArray(257);var n=0
                while(n<bytes.size){val count=input.read(bytes,n,bytes.size-n);if(count<0)break;n+=count}
                if(n>256)null else String(bytes,0,n,Charsets.UTF_8).trim().takeIf{it.isNotEmpty()&&it.matches(Regex("[A-Za-z0-9_.-]{1,128}"))}
            }
        }finally{p.destroyForcibly()}
    }.getOrNull()
}
private fun scanDeviceSecurity(context:Context):List<DeviceEvidence>{
    val rows=mutableListOf<DeviceEvidence>()
    fun add(label:String,value:String?){rows.add(DeviceEvidence(label,value ?: "Unavailable"))}
    add("Verified boot reported",getBootProperty("ro.boot.verifiedbootstate"))
    add("VBMeta device state",getBootProperty("ro.boot.vbmeta.device_state"))
    add("Flash lock property",getBootProperty("ro.boot.flash.locked"))
    add("Debuggable build property",getBootProperty("ro.debuggable"))
    add("Android build tags",Build.TAGS?.takeIf{it.isNotBlank()})
    add("Secure screen lock",runCatching{context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure?.let{if(it)"Configured" else "Not configured"}}.getOrNull())
    val manager=context.getSystemService(ConnectivityManager::class.java)
    add("VPN transport visible to this app",runCatching{
        val network=manager?.activeNetwork ?: return@runCatching null
        val capabilities=manager.getNetworkCapabilities(network) ?: return@runCatching null
        if(capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN))"Reported" else "Not reported on active network"
    }.getOrNull())
    add("Default HTTP proxy visible to this app",runCatching{
        if(manager==null)return@runCatching null
        val proxy=manager.defaultProxy
        if(proxy==null)"Not reported" else if(proxy.pacFileUrl!=android.net.Uri.EMPTY)"PAC configured" else "Proxy configured"
    }.getOrNull())
    add("Private DNS on active network",runCatching{
        val network=manager?.activeNetwork ?: return@runCatching null
        val link=manager.getLinkProperties(network) ?: return@runCatching null
        if(!link.isPrivateDnsActive)"Not reported active" else
            link.privateDnsServerName?.let{"Named private DNS: $it"} ?: "Opportunistic private DNS active"
    }.getOrNull())
    val certs=runCatching{
        val ks=KeyStore.getInstance("AndroidCAStore");ks.load(null,null)
        val aliases=ks.aliases()
        var system=0;var user=0;var unknown=0;var scanned=0
        val details=mutableListOf<DeviceEvidence>()
        while(aliases.hasMoreElements()){
            check(scanned++<4096){"CA inventory exceeds scan limit"}
            val alias=aliases.nextElement()
            when{
                alias.startsWith("system:")->system++
                alias.startsWith("user:")->{
                    user++
                    if(details.size<20){
                        val cert=ks.getCertificate(alias) as? X509Certificate
                        if(cert!=null){
                            val hash=MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString(""){"%02x".format(it.toInt() and 255)}
                            val validity=runCatching{cert.checkValidity();"Currently within validity period"}.getOrDefault("Outside validity period or invalid")
                            details.add(DeviceEvidence("User CA $user","SHA-256 $hash · $validity"))
                        }else details.add(DeviceEvidence("User CA $user","Certificate evidence unavailable"))
                    }
                }
                else->unknown++
            }
        }
        listOf(DeviceEvidence("Visible system CA aliases",system.toString()),DeviceEvidence("Visible user CA aliases",user.toString()),DeviceEvidence("Other CA aliases",unknown.toString()))+details
    }.getOrNull()
    if(certs==null)add("Visible Android CA store",null)else rows.addAll(certs)
    return rows
}

@Composable internal fun DeviceSecurityPanel(){
    val context=LocalContext.current
    var revision by remember{mutableIntStateOf(0)}
    var rows by remember{mutableStateOf<List<DeviceEvidence>?>(null)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    LaunchedEffect(revision){
        if(revision==0)return@LaunchedEffect
        busy=true;rows=null
        try{rows=withContext(Dispatchers.IO){scanDeviceSecurity(context)}}
        catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){message="Device security evidence unavailable"}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(7.dp)){
        Text("Device security & privacy",style=MaterialTheme.typography.titleLarge,modifier=Modifier.semantics{heading()})
        Text("Read-only local evidence. Boot properties are not hardware attestation or proof of root status. VPN/proxy values describe this app's visibility; user CAs can be legitimate. No certificate private keys, messages or network payloads are read or saved.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={message="";revision++}){Text("Scan device evidence")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        rows?.forEach{r->
            HorizontalDivider()
            Text(r.label,style=MaterialTheme.typography.labelLarge)
            Text(r.value,style=MaterialTheme.typography.bodySmall)
        }
        Text("Native settings",style=MaterialTheme.typography.titleMedium)
        for((label,action) in listOf("VPN settings" to Settings.ACTION_VPN_SETTINGS,"Network / Private DNS settings" to Settings.ACTION_WIRELESS_SETTINGS,"Security settings" to Settings.ACTION_SECURITY_SETTINGS,"Privacy settings" to Settings.ACTION_PRIVACY_SETTINGS)){
            TextButton(onClick={runCatching{context.startActivity(Intent(action))}.onFailure{message="Settings unavailable"}}){Text(label)}
        }
        if(message.isNotBlank())Text(message)
    }
}
