package `in`.amar.security

import android.content.Context
import android.net.InetAddresses
import android.os.SystemClock
import com.maxmind.db.Reader
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URL
import java.time.YearMonth
import java.time.ZoneOffset
import java.util.Locale
import java.util.zip.GZIPInputStream
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class PublicIntelStatus(
    val geoMonth:String="",val ipCount:Int?=null,val domainCount:Int?=null,
    val ipUpdated:Long=0,val domainUpdated:Long=0,val loading:Boolean=false,
    val countries:Map<String,String> = emptyMap(),val omitted:Long=0
)
internal object PublicNetworkIntelligence {
    private const val IP_URL="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
    private const val DOMAIN_URL="https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.mini-onlydomains.txt"
    private const val IP_TTL=60*60*1000L
    private const val DOMAIN_TTL=48*60*60*1000L
    private const val DAY=86400000L
    private data class Sample(val context:Context,val uid:Int,val ip:String,val domain:String?,val mode:String,val session:Long,val securityOnly:Boolean=false,val refreshOnly:Boolean=false)
    private val queue=Channel<Sample>(256)
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.IO)
    private val mutable=MutableStateFlow(PublicIntelStatus())
    val state=mutable.asStateFlow()
    // Reader and feed snapshots owned exclusively by the single analysis coroutine.
    private var geo:Reader?=null
    private var geoVersion:YearMonth?=null
    private data class BlockSnapshot(val values:Set<String>,val at:Long)
    @Volatile private var ipSnapshot:BlockSnapshot?=null
    @Volatile private var domainSnapshot:BlockSnapshot?=null
    private var ips:Set<String>?=null
    private var domains:Set<String>?=null
    private var ipAt=0L
    private var domainAt=0L
    private var nextIp=0L
    private var nextDomain=0L
    private var nextGeo=0L
    private var activeSession=0L
    private var active=false
    private val recent=object:LinkedHashMap<String,Long>(512,.75f,true){
        override fun removeEldestEntry(eldest:MutableMap.MutableEntry<String,Long>?):Boolean=size>4096
    }
    init{
        scope.launch{
            for(s in queue){
                if(!current(s.session))continue
                runCatching{refresh(!s.securityOnly)}
                if(!current(s.session)||s.refreshOnly)continue
                val country=if(s.securityOnly)null else runCatching{lookup(s.ip)}.getOrNull()
                val now=SystemClock.elapsedRealtime()
                if(country!=null)rememberCountry(s,country)
                val matchedIp=ips?.contains(s.ip)==true&&now-ipAt in 0..IP_TTL
                val matchedDomain=s.domain!=null&&domains?.contains(s.domain)==true&&now-domainAt in 0..DOMAIN_TTL
                if(matchedIp)alert(s,"network:indicator:feodo:",s.ip,"Botnet C2 IP list match","abuse.ch Feodo Tracker (recommended)")
                if(matchedDomain)alert(s,"network:indicator:domain:",s.domain.orEmpty(),"Threat domain list match","HaGeZi TIF Mini")
                if(country=="CN")alert(s,"network:country:CN:","CN","China endpoint detected","IP Geolocation by DB-IP; country alone is not a threat")
            }
        }
    }
    @Synchronized fun begin(){activeSession++;active=true;recent.clear();mutable.value=mutable.value.copy(countries=emptyMap(),omitted=0)}
    @Synchronized fun end(){active=false;activeSession++;recent.clear()}
    @Synchronized private fun current(session:Long)=active&&activeSession==session
    @Synchronized fun requestRefresh(c:Context,securityOnly:Boolean){
        if(active)queue.trySend(Sample(c.applicationContext,-1,"",null,"normal",activeSession,securityOnly,true))
    }
    @Synchronized fun offer(c:Context,uid:Int,ip:String,domain:String?,mode:String,securityOnly:Boolean=false){
        if(!active)return
        val now=SystemClock.elapsedRealtime()
        val key="$uid|$ip|${domain.orEmpty()}|$mode"
        val previous=recent[key]
        if(previous!=null&&now-previous<60000L)return
        if(queue.trySend(Sample(c.applicationContext,uid,ip,domain,mode,activeSession,securityOnly)).isSuccess)recent[key]=now
        else mutable.value=mutable.value.copy(omitted=mutable.value.omitted+1)
    }
    private fun fetch(url:String,max:Int):ByteArray{
        val c=URL(url).openConnection() as HttpsURLConnection
        try{
            c.instanceFollowRedirects=false;c.connectTimeout=8000;c.readTimeout=8000;c.useCaches=false
            c.setRequestProperty("Accept-Encoding","identity")
            check(c.responseCode==200)
            return c.inputStream.use{bounded(it,max)}
        }finally{c.disconnect()}
    }
    private fun bounded(input:java.io.InputStream,max:Int):ByteArray{
        val out=ByteArrayOutputStream()
        val buf=ByteArray(8192)
        while(true){val n=input.read(buf);if(n<0)break;check(out.size()+n<=max);out.write(buf,0,n)}
        return out.toByteArray()
    }
    private fun refresh(includeGeo:Boolean){
        val now=SystemClock.elapsedRealtime()
        if(now<nextIp&&now<nextDomain&&(!includeGeo||now<nextGeo))return
        update{it.copy(loading=true)}
        try{
            if(now>=nextIp){
                nextIp=now+15*60000L
                runCatching{
                    val data=fetch(IP_URL,1024*1024).toString(Charsets.UTF_8)
                    val checked=parseIpFeed(data)
                    ips=checked;ipAt=SystemClock.elapsedRealtime();ipSnapshot=BlockSnapshot(checked,ipAt)
                    update{it.copy(ipCount=ips?.size,ipUpdated=System.currentTimeMillis())}
                }
            }
            if(now>=nextDomain){
                nextDomain=now+DAY
                runCatching{
                    val data=fetch(DOMAIN_URL,8*1024*1024).toString(Charsets.UTF_8)
                    val checked=parseDomainFeed(data)
                    domains=checked;domainAt=SystemClock.elapsedRealtime();domainSnapshot=BlockSnapshot(checked,domainAt)
                    update{it.copy(domainCount=domains?.size,domainUpdated=System.currentTimeMillis())}
                }.onFailure{nextDomain=now+60*60000L}
            }
            if(includeGeo&&now>=nextGeo){
                nextGeo=now+DAY
                val month=YearMonth.now(ZoneOffset.UTC)
                if(geoVersion!=month){
                    for(version in listOf(month,month.minusMonths(1))){
                        if(geoVersion==version)break
                        val loaded=runCatching{
                            val bytes=fetch("https://download.db-ip.com/free/dbip-country-lite-$version.mmdb.gz",16*1024*1024)
                            val raw=GZIPInputStream(ByteArrayInputStream(bytes)).use{bounded(it,32*1024*1024)}
                            Reader(ByteArrayInputStream(raw))
                        }.getOrNull()?:continue
                        runCatching{geo?.close()}
                        geo=loaded;geoVersion=version
                        update{it.copy(geoMonth=version.toString())}
                        break
                    }
                }
            }
        }finally{
            update{it.copy(loading=false)}
        }
    }
    @Synchronized private fun update(f:(PublicIntelStatus)->PublicIntelStatus){mutable.value=f(mutable.value)}
    @Synchronized private fun rememberCountry(s:Sample,code:String){
        if(!current(s.session))return
        val rows=mutable.value.countries
        if(rows[s.ip]==code)return
        if(rows.size<2048||rows.containsKey(s.ip))mutable.value=mutable.value.copy(countries=rows+(s.ip to code))
    }
    private fun lookup(ip:String):String?{
        val v=geoVersion?:return null
        if(v<YearMonth.now(ZoneOffset.UTC).minusMonths(2))return null
        val record=geo?.get(InetAddresses.parseNumericAddress(ip),Map::class.java)?:return null
        val code=(record["country"] as? Map<*,*>)?.get("iso_code") as? String
        return code?.takeIf{it.matches(Regex("[A-Z]{2}"))&&it!="ZZ"}
    }
    private fun alert(s:Sample,prefix:String,target:String,title:String,source:String){
        if(!current(s.session))return
        if(prefix.startsWith("network:indicator:"))SimpleSchedule.requestUid(s.context,s.uid)
        val owner=runCatching{
            val pm=s.context.packageManager
            val pkg=pm.getPackagesForUid(s.uid)?.singleOrNull()?:return@runCatching null
            val info=pm.getApplicationInfo(pkg,0)
            if(info.uid!=s.uid)return@runCatching null
            pm.getApplicationLabel(info).toString().take(100)+" ("+pkg+")"
        }.getOrNull()?:if(s.uid>=0)"UID "+s.uid+" (unattributed)" else "Unknown owner"
        SecurityAlerts.report(s.context,SimpleFinding(prefix+s.uid+":"+target.take(240),title,
            "Observed outgoing sample · "+owner+" · "+s.mode+" · IP "+s.ip+
                (s.domain?.let{" · DNS question "+it}?:"")+" · "+source+
                ". Not proof of infection or successful connection.",category="Security"))
    }
    /** Pure lookup against atomically published, validated immutable feeds.
     * No disk, DNS, network requests or lock contention on the packet path. */
    fun blocks(ip:String,domain:String?):Boolean{
        val now=SystemClock.elapsedRealtime()
        val a=ipSnapshot
        if(a!=null&&now-a.at in 0..IP_TTL&&ip in a.values)return true
        val b=domainSnapshot
        return b!=null&&now-b.at in 0..DOMAIN_TTL&&domain!=null&&domain.lowercase(Locale.ROOT).trimEnd('.') in b.values
    }
    internal fun parseIpFeed(text:String):Set<String>{
        check(text.length<=1024*1024&&text.contains("Feodo Tracker Botnet C2 IP Blocklist")&&text.contains("(recommended)"))
        val rows=linkedSetOf<String>()
        var end:Int?=null
        for(raw in text.lineSequence()){
            val line=raw.trim()
            if(line.startsWith("# END ")){end=line.removePrefix("# END ").substringBefore(' ').toIntOrNull();continue}
            if(line.isBlank()||line.startsWith("#"))continue
            check(end==null&&validIpv4(line)&&rows.add(line)&&rows.size<=20000)
        }
        check(end==rows.size)
        return rows
    }
    internal fun validIpv4(s:String):Boolean{
        val parts=s.split('.')
        return parts.size==4&&parts.all{it.length in 1..3&&it.all{c->c in '0'..'9'}&&(it.toIntOrNull()?:-1) in 0..255&&(it=="0"||!it.startsWith('0'))}
    }
    internal fun parseDomainFeed(text:String):Set<String>{
        check(text.length<=8*1024*1024)
        val rows=HashSet<String>()
        for(raw in text.lineSequence()){
            val line=raw.trim().lowercase(Locale.ROOT)
            if(line.isBlank()||line.startsWith("#")||line.startsWith("!"))continue
            val name=line.removePrefix("*.")
            check(name.length in 3..253&&name.contains('.')&&name.split('.').all{it.length in 1..63&&it.first().isLetterOrDigit()&&it.last().isLetterOrDigit()&&it.all{ch->ch in 'a'..'z'||ch in '0'..'9'||ch=='-'}})
            rows.add(name);check(rows.size<=350000)
        }
        check(rows.size>=100)
        return rows
    }
}
