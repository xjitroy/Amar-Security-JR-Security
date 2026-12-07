package `in`.amar.security

import android.app.*
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.net.Uri
import android.os.*
import android.content.pm.PackageManager
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicBoolean

/** Provisioned configurations are held in memory only. Never bundle client private keys in a public repo. */
internal object CountryVpnProfiles {
    private val mutable=MutableStateFlow<Map<VpnCountry,List<Config>>>(emptyMap())
    val profiles=mutable.asStateFlow()
    private val vpnBookReceived=java.util.WeakHashMap<Config,Long>()
    @Synchronized fun putVpnBook(country:VpnCountry,config:Config){
        val old=mutable.value[country].orEmpty()
        // A freshly generated profile replaces an old provider profile for the same endpoint.
        val endpoint=config.peers.single().endpoint.orElseThrow()
        val replaced=old.filter{it in vpnBookReceived&&it.peers.single().endpoint.orElseThrow()==endpoint}
        val merged=(old.filterNot{it in replaced}+config).distinct()
        require(merged.size<=20)
        val received=vpnBookReceived[config]?:android.os.SystemClock.elapsedRealtime()
        vpnBookReceived[config]=received
        mutable.value=mutable.value+(country to merged)
    }
    @Synchronized fun usable(country:VpnCountry):List<Config> = mutable.value[country].orEmpty().filter{isUsable(it)}
    @Synchronized fun isUsable(config:Config):Boolean{
        val received=vpnBookReceived[config]?:return true
        return VpnBookLifetime.remaining(received,android.os.SystemClock.elapsedRealtime())>0
    }
    @Synchronized fun renewalDue(country:VpnCountry):Boolean=mutable.value[country].orEmpty().any{config->
        vpnBookReceived[config]?.let{VpnBookLifetime.renewalDue(it,android.os.SystemClock.elapsedRealtime())}==true
    }
    @Synchronized fun pruneExpired(country:VpnCountry){
        // Keep age records for active worker snapshots even if profile removed.
        val old=mutable.value[country].orEmpty()
        val fresh=old.filter{isUsable(it)}
        if(fresh!=old)mutable.value=mutable.value+(country to fresh)
    }
    @Synchronized fun put(country:VpnCountry,configs:List<Config>){
        require(configs.isNotEmpty()&&configs.size<=20)
        val merged=(mutable.value[country].orEmpty()+configs).distinct()
        require(merged.size<=20){"Country profile limit"}
        mutable.value=mutable.value+(country to merged)
    }
    @Synchronized fun clear(country:VpnCountry){mutable.value=mutable.value-country}
    fun read(c:Context,uri:Uri):Config {
        val data=c.contentResolver.openInputStream(uri)?.use { input ->
            val bytes=java.io.ByteArrayOutputStream()
            val buf=ByteArray(4096)
            while(true){val n=input.read(buf);if(n<0)break;check(bytes.size()+n<=65536);bytes.write(buf,0,n)}
            bytes.toByteArray()
        } ?: error("Unavailable profile")
        return parse(data)
    }
    /** Takes ownership of the supplied byte array and clears it, even on rejection. */
    fun parse(data:ByteArray):Config {
        try {
            require(data.size in 1..65536)
            val cfg=Config.parse(data.inputStream())
            val iface=cfg.getInterface()
            val peer=cfg.peers.single()
            val routes=peer.allowedIps
            check(peer.endpoint.isPresent&&peer.persistentKeepalive.orElse(0)>0)
            check(routes.any{it.mask==0&&it.address is java.net.Inet4Address&&it.address.isAnyLocalAddress})
            check(routes.any{it.mask==0&&it.address is java.net.Inet6Address&&it.address.isAnyLocalAddress})
            check(iface.dnsServers.isNotEmpty()&&iface.addresses.isNotEmpty())
            check(iface.includedApplications.isEmpty()&&iface.excludedApplications.isEmpty())
            return cfg
        } finally {data.fill(0)}
    }
}
internal data class GlobalVpnStatus(val country:VpnCountry?=null,val phase:String="idle",val attempt:Int=0,val rxBytes:Long?=null,val txBytes:Long?=null,val guarded:Boolean=false,val filtering:Boolean=false,val monitoring:Boolean=false,val latencyMs:Long?=null) {
    val active:Boolean get()=country!=null
}
class GlobalVpnControllerService:Service() {
    companion object {
        private const val CHANNEL="global_vpn"
        private const val NOTIFICATION=7420
        private const val START="global.start"
        private const val STOP="global.stop"
        private val mutable=MutableStateFlow(GlobalVpnStatus())
        internal val status=mutable.asStateFlow()
        internal fun guardedStatus(s:GlobalVpnStatus){mutable.value=s}
        internal fun notificationReady(c:Context):Boolean {
            val nm=c.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CHANNEL,"Amar Secure VPN · Normal",NotificationManager.IMPORTANCE_LOW))
            return nm.areNotificationsEnabled()&&(nm.getNotificationChannel(CHANNEL)?.importance?:NotificationManager.IMPORTANCE_NONE)!=NotificationManager.IMPORTANCE_NONE &&
                (Build.VERSION.SDK_INT<33||c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)==PackageManager.PERMISSION_GRANTED)
        }
        internal fun start(c:Context,country:VpnCountry,guarded:Boolean=true) {
            if(guarded){GuardedVpnService.start(c,country);return}
            check(NetworkRuleStore.read(c).empty&&!VpnBrowsingProtection.feedBlocking(c)){"Endpoint firewall requires monitored Normal VPN"}
            check(VpnService.prepare(c)==null)
            check(CountryVpnProfiles.usable(country).isNotEmpty())
            check(!status.value.active&&!LocalMonitorService.status.value.active&&FirewallState.state.value.target==null&&FirewallState.state.value.phase!="Starting"&&!readVpnPolicy(c).startupBlocked)
            check(notificationReady(c))
            c.startForegroundService(Intent(c,GlobalVpnControllerService::class.java).setAction(START).putExtra("country",country.name))
        }
        internal fun stop(c:Context){if(status.value.guarded){GuardedVpnService.stop(c);return};c.startService(Intent(c,GlobalVpnControllerService::class.java).setAction(STOP))}
    }
    private val stopping=AtomicBoolean(false)
    private var filtering=false
    private var worker:Thread?=null
    private val nm get()=getSystemService(NotificationManager::class.java)
    override fun onBind(intent:Intent?)=null
    private fun notification(s:GlobalVpnStatus):Notification {
        val bn=ExperiencePreferences.language(this)=="bn"
        val title="Amar Secure VPN"
        val stop=PendingIntent.getService(this,7421,Intent(this,GlobalVpnControllerService::class.java).setAction(STOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val open=PendingIntent.getActivity(this,7422,Intent(this,MainActivity::class.java).putExtra("open_network_review",true).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle(title)
            .setContentText((s.country?.label.orEmpty())+" · "+globalVpnPhase(s.phase,bn))
            .setStyle(Notification.BigTextStyle().bigText((s.country?.label.orEmpty())+" · "+globalVpnPhase(s.phase,bn)+"\n"+VpnBrowsingProtection.status(filtering,bn))).setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null,if(bn)"বন্ধ করুন" else "Disconnect",stop).build()).build()
    }
    private fun publish(s:GlobalVpnStatus){val previous=mutable.value;mutable.value=s.copy(filtering=filtering);if(previous.phase!=s.phase||previous.country!=s.country)runCatching{nm.notify(NOTIFICATION,notification(s))}}
    override fun onStartCommand(intent:Intent?,flags:Int,startId:Int):Int {
        if(intent?.action==STOP){stopping.set(true);worker?.interrupt();if(worker==null)stopSelf();return START_NOT_STICKY}
        if(intent?.action!=START){if(worker==null)stopSelf();return START_NOT_STICKY}
        if(worker!=null)return START_NOT_STICKY
        val country=runCatching{VpnCountry.valueOf(intent.getStringExtra("country").orEmpty())}.getOrNull()
        val configs=country?.let{CountryVpnProfiles.usable(it)}.orEmpty()
        if(country==null||configs.isEmpty()||status.value.active||FirewallState.state.value.target!=null||FirewallState.state.value.phase=="Starting"||!notificationReady(this)||VpnService.prepare(this)!=null||readVpnPolicy(this).startupBlocked||!NetworkRuleStore.read(this).empty||VpnBrowsingProtection.feedBlocking(this)){
            stopSelf();return START_NOT_STICKY
        }
        stopping.set(false)
        filtering=VpnBrowsingProtection.enabled(this)
        val first=GlobalVpnStatus(country,"connecting",filtering=filtering)
        mutable.value=first
        try {
            startForeground(NOTIFICATION,notification(first))
            worker=Thread({runSession(country,configs)},"global-vpn").apply{start()}
        }catch(_:Exception){mutable.value=GlobalVpnStatus(phase="failed");stopSelf()}
        return START_NOT_STICKY
    }
    private fun runSession(country:VpnCountry,configs:List<Config>) {
        var backend:GoBackend?=null
        val tunnel=object:Tunnel {
            override fun getName()="amar-global"
            override fun onStateChange(newState:Tunnel.State){}
        }
        var result="stopped"
        try {
            val engine=GoBackend(applicationContext)
            backend=engine
            // Immutable per-session candidate pool. Never read profiles for a different country during retries.
            val retry=CountryVpnRetry(configs.toList())
            var attempt=0
            while(!stopping.get()){
                if(VpnService.prepare(this)!=null||!notificationReady(this)){result="revoked";break}
                // Do not replace a different active VPN (including our separate local monitor).
                if(LocalMonitorService.status.value.active||readVpnPolicy(this).startupBlocked){
                    publish(GlobalVpnStatus(country,"waiting",attempt))
                    Thread.sleep(5000)
                    continue
                }
                val cm=getSystemService(android.net.ConnectivityManager::class.java)
                val caps=cm?.activeNetwork?.let{cm.getNetworkCapabilities(it)}
                if(caps?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)!=true){
                    publish(GlobalVpnStatus(country,"offline",attempt))
                    Thread.sleep(5000)
                    continue
                }
                val config=retry.next()?:break
                attempt=(attempt+1).coerceAtMost(Int.MAX_VALUE-1)
                publish(GlobalVpnStatus(country,"connecting",attempt))
                var verified=false
                var verifiedAt=0L
                val attemptStart=SystemClock.elapsedRealtime()
                val began=System.currentTimeMillis()
                try {
                    engine.setState(tunnel,Tunnel.State.UP,VpnBrowsingProtection.configure(config,filtering))
                    val deadline=SystemClock.elapsedRealtime()+25_000
                    var nextCountryCheck=0L
                    while(!stopping.get()){
                        if(VpnService.prepare(this)!=null||!notificationReady(this)){result="revoked";stopping.set(true);break}
                        if(engine.getState(tunnel)!=Tunnel.State.UP)break
                        val stats=engine.getStatistics(tunnel)
                        val latest=stats.peers().maxOfOrNull{stats.peer(it)?.latestHandshakeEpochMillis()?:0L}?:0L
                        val now=System.currentTimeMillis()
                        val fresh=latest>0&&latest>=began-2000&&now-latest in -2000L..180_000L
                        if(fresh && (!verified || SystemClock.elapsedRealtime()>=nextCountryCheck)){
                            publish(GlobalVpnStatus(country,"checking_country",attempt))
                            val observed=VpnExitCountry.observe(this)
                            if(stopping.get())break
                            if(observed!=VpnExitCountry.expected(country)){
                                if(observed!=null)SecurityAlerts.report(this,SimpleFinding("vpn:country-mismatch","VPN exit country mismatch","Selected "+country.label+"; observed IP country "+observed+". The server is rejected; retry stays in selected country.",category="Security"))
                                publish(GlobalVpnStatus(country,if(observed==null)"country_unknown" else "country_mismatch",attempt))
                                break
                            }
                            if(!verified){
                                verified=true
                                verifiedAt=SystemClock.elapsedRealtime()
                                retry.recordSuccess(config,verifiedAt-attemptStart)
                            }
                            nextCountryCheck=SystemClock.elapsedRealtime()+300_000
                            publish(GlobalVpnStatus(country,"connected",attempt,stats.totalRx().takeIf{it>=0},stats.totalTx().takeIf{it>=0}))
                        }
                        if(verified&&mutable.value.phase=="connected")publish(GlobalVpnStatus(country,"connected",attempt,stats.totalRx().takeIf{it>=0},stats.totalTx().takeIf{it>=0}))
                        if(!verified&&SystemClock.elapsedRealtime()>=deadline)break
                        if(verified&&!fresh)break
                        Thread.sleep(if(verified)5000 else 1000)
                    }
                }catch(_:InterruptedException){stopping.set(true)}
                catch(_:Exception){/* No credentials or exception details in logs. */}
                finally {
                    // Never begin a new attempt if the old tunnel cannot be closed.
                    if(runCatching{engine.setState(tunnel,Tunnel.State.DOWN,null);engine.getState(tunnel)==Tunnel.State.DOWN}.getOrDefault(false)==false){
                        result="failed";stopping.set(true)
                    }
                }
                if(!stopping.get()){
                    if(!verified || SystemClock.elapsedRealtime()-verifiedAt<60_000)retry.recordFailure(config)
                    publish(GlobalVpnStatus(country,"retrying",attempt))
                    Thread.sleep(retry.failureDelayMs())
                }
            }
        }catch(_:InterruptedException){}catch(_:Exception){result="failed"}
        finally{
            runCatching{backend?.setState(tunnel,Tunnel.State.DOWN,null)}
            Handler(Looper.getMainLooper()).post{
                mutable.value=GlobalVpnStatus(phase=result);worker=null
                stopForeground(STOP_FOREGROUND_REMOVE);stopSelf()
            }
        }
    }
    override fun onDestroy(){stopping.set(true);worker?.interrupt();super.onDestroy()}
}
internal fun globalVpnPhase(s:String,bn:Boolean):String=when(s){
    "renewal_required"->if(bn)"VPN প্রোফাইল নবীকরণ প্রয়োজন" else "VPN profile renewal required"
    "qualifying"->if(bn)"সার্ভারের latency পরীক্ষা চলছে" else "Checking server latency"
    "connecting"->if(bn)"সুরক্ষিত সংযোগের চেষ্টা চলছে" else "Establishing authenticated tunnel"
    "connected"->if(bn)"সংযোগ ও IP দেশের মিল যাচাই হয়েছে" else "Handshake and exit-country match observed"
    "checking_country"->if(bn)"VPN-এর IP দেশ যাচাই চলছে" else "Checking VPN exit country"
    "country_unknown"->if(bn)"IP দেশ যাচাই করা যায়নি" else "Exit country could not be verified"
    "country_mismatch"->if(bn)"IP দেশ মেলেনি; সার্ভার বাতিল" else "Exit country mismatch; rejecting server"
    "retrying"->if(bn)"একই দেশের অন্য সার্ভার চেষ্টা চলছে" else "Retrying another server in the same country"
    "waiting"->if(bn)"অন্য VPN বন্ধ হওয়ার অপেক্ষায়; দেশ অপরিবর্তিত" else "Waiting for VPN availability; country unchanged"
    "offline"->if(bn)"ইন্টারনেটের অপেক্ষায়; দেশ অপরিবর্তিত" else "Waiting for network; country unchanged"
    "revoked"->if(bn)"VPN বা নোটিফিকেশন অনুমতি নেই" else "VPN or notification permission revoked"
    "conflict"->if(bn)"অন্য VPN সক্রিয় বা VPN অবস্থা অজানা" else "Another VPN is active or VPN state is unknown"
    "failed"->if(bn)"VPN চালানো যায়নি" else "VPN unavailable"
    else->if(bn)"সংযোগ বিচ্ছিন্ন" else "Disconnected"
}
