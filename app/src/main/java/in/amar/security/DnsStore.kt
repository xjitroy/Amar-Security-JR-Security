package `in`.amar.security

import android.content.Context
import android.provider.Settings
import android.os.Process
import android.os.UserManager
import android.app.admin.DevicePolicyManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal data class DnsState(val mode:String?,val host:String?){
    fun valid():Boolean=(mode==null||mode in setOf("off","opportunistic","hostname"))&&
        (host==null||validDnsHost(host))&&(mode!="hostname"||host!=null)
    fun json()=JSONObject().put("mode",mode?:JSONObject.NULL).put("host",host?:JSONObject.NULL)
    companion object{
        fun parse(raw:String):DnsState?=runCatching{
            require(raw.length<=1024)
            val j=JSONObject(raw)
            require(j.has("mode")&&j.has("host"))
            DnsState(if(j.isNull("mode"))null else j.getString("mode"),if(j.isNull("host"))null else j.getString("host")).takeIf{it.valid()}
        }.getOrNull()
    }
}
internal fun validDnsHost(h:String)=h.length in 1..253&&h.contains('.')&&h.split('.').all{label->
    label.length in 1..63&&label.matches(Regex("[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"))
}&&h.any{it in 'a'..'z'||it in 'A'..'Z'}
internal data class DnsPreset(val name:String,val host:String,val detail:String,val family:Boolean=false)
internal val dnsPresets=listOf(
    DnsPreset("AdGuard · Ad & tracker blocking","dns.adguard-dns.com","Ads and trackers"),
    DnsPreset("AdGuard · Family protection","family.adguard-dns.com","Ads, trackers, adult sites; Safe Search where supported",true),
    DnsPreset("AdGuard · Unfiltered","unfiltered.adguard-dns.com","Encrypted DNS without filtering"),
    DnsPreset("Control D · Ads & tracking","p2.freedns.controld.com","Ads, trackers and malware"),
    DnsPreset("Control D · Family","family.freedns.controld.com","Broader family content filtering",true),
    DnsPreset("Cloudflare · Security","security.cloudflare-dns.com","Malicious domains; not general ad blocking"),
    DnsPreset("Cloudflare · Family","family.cloudflare-dns.com","Malware and adult content; not general ad blocking",true),
    DnsPreset("Quad9 · Security","dns.quad9.net","Malicious domains; not general ad blocking")
)
internal fun readDnsState(c:Context):DnsState?=runCatching{
    DnsState(Settings.Global.getString(c.contentResolver,"private_dns_mode"),
        Settings.Global.getString(c.contentResolver,"private_dns_specifier")).takeIf{it.valid()}
}.getOrNull()
/** No managed-device override, work-profile configuration or VPN replacement. */
internal fun dnsMayWrite(c:Context):Boolean=runCatching{
    val u=c.getSystemService(UserManager::class.java) ?: return@runCatching false
    val d=c.getSystemService(DevicePolicyManager::class.java) ?: return@runCatching false
    val n=c.getSystemService(ConnectivityManager::class.java) ?: return@runCatching false
    Process.myUid()/100000==0&&u.userProfiles.size==1&&!u.hasUserRestriction(UserManager.DISALLOW_CONFIG_PRIVATE_DNS)&&
        d.activeAdmins.isNullOrEmpty()&&
        n.allNetworks.none{n.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true}
}.getOrDefault(false)
internal fun dnsNetworkEvidence(c:Context):String=runCatching{
    val manager=c.getSystemService(ConnectivityManager::class.java) ?: return@runCatching "Unavailable"
    val link=manager.activeNetwork?.let(manager::getLinkProperties) ?: return@runCatching "No visible active network"
    if(link.isPrivateDnsActive)link.privateDnsServerName?.let{"Active: $it"}?:"Automatic encrypted DNS reported"
    else "Encrypted DNS not yet reported active"
}.getOrDefault("Unavailable")
/** Write ordering and intermediate state are shared by service and durable recovery. */
internal fun dnsSteps(before:DnsState,after:DnsState):List<Pair<String,DnsState>>{
    require(before.valid()&&after.valid())
    val result=mutableListOf<Pair<String,DnsState>>()
    var state=before
    fun host(){if(state.host!=after.host){state=state.copy(host=after.host);result.add("private_dns_specifier" to state)}}
    fun mode(){if(state.mode!=after.mode){state=state.copy(mode=after.mode);result.add("private_dns_mode" to state)}}
    if(after.mode=="hostname"){host();mode()}else{mode();host()}
    return result
}
internal data class DnsJournal(val original:DnsState,val before:DnsState,val target:DnsState,val phase:String){
    fun json()=JSONObject().put("schema",1).put("original",original.json()).put("before",before.json()).put("target",target.json()).put("phase",phase)
    fun candidates()=(listOf(before)+dnsSteps(before,target).map{it.second}).toSet()
}
private val dnsMutex=Mutex()
internal class DnsStore(context:Context){
    private val c=context.applicationContext
    private val file=AtomicFile(File(c.noBackupFilesDir,"private-dns-recovery.json"))
    private fun load():DnsJournal?{
        val raw=try{file.openRead().use{input->
            val b=ByteArray(4097);var n=0
            while(n<b.size){val k=input.read(b,n,b.size-n);if(k<0)break;n+=k}
            check(n<=4096);String(b,0,n,Charsets.UTF_8)
        }}catch(e:java.io.FileNotFoundException){
            if(file.baseFile.exists()||File(file.baseFile.path+".bak").exists()||File(file.baseFile.path+".new").exists())throw e
            return null
        }
        val j=JSONObject(raw);check(j.getInt("schema")==1)
        fun state(k:String)=DnsState.parse(j.getJSONObject(k).toString())?:error("Invalid DNS record")
        val phase=j.getString("phase");check(phase in setOf("PENDING","VERIFIED","UNCERTAIN"))
        return DnsJournal(state("original"),state("before"),state("target"),phase)
    }
    private fun save(j:DnsJournal){
        val stream=file.startWrite()
        try{stream.write(j.json().toString().toByteArray(Charsets.UTF_8));file.finishWrite(stream)}
        catch(e:Exception){file.failWrite(stream);throw e}
    }
    suspend fun record()=dnsMutex.withLock{withContext(Dispatchers.IO){load()}}
    private suspend fun change(before:DnsState,after:DnsState)=withBackgroundService(c){it.changePrivateDns(before.json().toString(),after.json().toString())}
    suspend fun apply(host:String):String=dnsMutex.withLock{
        if(dnsPresets.none{it.host==host})return@withLock "Unknown DNS preset"
        if(!dnsMayWrite(c))return@withLock "Device policy, profile or VPN prevents direct change; use Android settings"
        val before=readDnsState(c) ?: return@withLock "Current DNS state unavailable"
        val old=withContext(Dispatchers.IO){load()}
        if(old!=null&&(old.phase!="VERIFIED"||before!=old.target))return@withLock "Resolve existing recovery or external DNS change first"
        val after=DnsState("hostname",host)
        if(before==after)return@withLock "Already configured"
        val j=DnsJournal(old?.original?:before,before,after,"PENDING")
        withContext(Dispatchers.IO){save(j)}
        val outcome=change(before,after)
        val actual=readDnsState(c)
        if(outcome=="VERIFIED"&&actual==after){
            withContext(Dispatchers.IO){save(j.copy(phase="VERIFIED"))}
            return@withLock "DNS configured; check active network validation"
        }
        if(outcome in setOf("REJECTED","STALE","UNCHANGED")&&actual==before){
            withContext(Dispatchers.IO){if(old==null)file.delete()else save(old)}
            return@withLock "No verified change; previous setting retained"
        }
        withContext(Dispatchers.IO){save(j.copy(phase="UNCERTAIN"))}
        "DNS change uncertain; restore saved setting or review native settings"
    }
    suspend fun restore():String=dnsMutex.withLock{
        val j=withContext(Dispatchers.IO){load()} ?: return@withLock "No saved DNS setting"
        val current=readDnsState(c) ?: return@withLock "Current DNS unavailable"
        if(current==j.original){withContext(Dispatchers.IO){file.delete()};return@withLock "Original DNS already reported"}
        if(!dnsMayWrite(c))return@withLock "Direct restore unavailable; use Android settings"
        if(current !in j.candidates()||(j.phase=="VERIFIED"&&current!=j.target))return@withLock "External DNS change detected; no overwrite"
        val restore=DnsJournal(j.original,current,j.original,"PENDING")
        withContext(Dispatchers.IO){save(restore)}
        val outcome=change(current,j.original)
        if(outcome=="VERIFIED"&&readDnsState(c)==j.original){
            withContext(Dispatchers.IO){file.delete()};return@withLock "Original DNS settings restored and read back"
        }
        withContext(Dispatchers.IO){save(restore.copy(phase="UNCERTAIN"))}
        "Restore not verified; recovery retained"
    }
    suspend fun discard()=dnsMutex.withLock{withContext(Dispatchers.IO){file.delete()}}
}
