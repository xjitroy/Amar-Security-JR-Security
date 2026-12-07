package `in`.amar.security

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.VpnService
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Each route must be a canonical numeric host, never a CIDR or DNS name. */
internal fun selectedUdpRoutes(raw:String):List<String>?{
    if(raw.length>384)return null
    val values=raw.split(',').map{it.trim()}
    if(values.size !in 1..8||values.any{it.isEmpty()})return null
    val routes=values.map{NativeCore.numericHostRoute(it) ?: return null}
    return routes.takeIf{it.distinct().size==it.size}
}

internal data class FirewallStatus(val phase:String="Stopped",val target:String?=null,val expiresElapsed:Long?=null)
internal data class ObservedEndpoint(val ip:String,val samples:Int,val firstSeen:Long,val lastSeen:Long)
internal data class ObservedDns(val name:String,val samples:Int,val firstSeen:Long,val lastSeen:Long)
internal data class ObservedFlow(val ip:String,val transport:String,val port:Int,val samples:Int,val lastSeen:Long,val ownerMatches:Int=0,val ownerUnknown:Int=0)
internal data class DiscardSnapshot(val target:String?,val ips:List<ObservedEndpoint>,val dns:List<ObservedDns>,val inspectDns:Boolean,val flows:List<ObservedFlow> = emptyList(),val flowOverflow:Boolean=false)
internal object DiscardEvidence {
    private val entries=linkedMapOf<String,ObservedEndpoint>()
    private val queries=linkedMapOf<String,ObservedDns>()
    private val flows=linkedMapOf<String,ObservedFlow>()
    private var flowOverflow=false
    private var target:String?=null
    private var generation=0L
    private var dnsEnabled=false
    @Synchronized fun reset(pkg:String?=null,dns:Boolean=false):Long{
        entries.clear();queries.clear();flows.clear();flowOverflow=false;target=pkg;dnsEnabled=pkg!=null&&dns
        generation++
        return generation
    }
    @Synchronized fun add(ip:String,token:Long){
        if(target==null||generation!=token)return
        val now=android.os.SystemClock.elapsedRealtime()
        val old=entries[ip]
        if(old!=null)entries[ip]=old.copy(samples=(old.samples+1).coerceAtMost(1000000),lastSeen=now)
        else if(entries.size<128)entries[ip]=ObservedEndpoint(ip,1,now,now)
    }
    @Synchronized fun addDns(name:String,token:Long){
        if(!dnsEnabled||generation!=token)return
        val now=android.os.SystemClock.elapsedRealtime()
        val old=queries[name]
        if(old!=null)queries[name]=old.copy(samples=(old.samples+1).coerceAtMost(1000000),lastSeen=now)
        else if(queries.size<64)queries[name]=ObservedDns(name,1,now,now)
    }
    @Synchronized fun addFlow(raw:String,token:Long,owner:OwnerEvidence){
        if(target==null||generation!=token||owner==OwnerEvidence.MISMATCH)return
        val parts=raw.split('|')
        if(parts.size!=3||parts[1] !in setOf("TCP","UDP"))return
        val port=parts[2].toIntOrNull()?.takeIf{it in 1..65535}?:return
        val old=flows[raw]
        if(old==null&&flows.size>=128){flowOverflow=true;return}
        flows[raw]=ObservedFlow(parts[0],parts[1],port,((old?.samples?:0)+1).coerceAtMost(1000000),android.os.SystemClock.elapsedRealtime(),((old?.ownerMatches?:0)+if(owner==OwnerEvidence.MATCHED)1 else 0).coerceAtMost(1000000),((old?.ownerUnknown?:0)+if(owner==OwnerEvidence.UNKNOWN)1 else 0).coerceAtMost(1000000))
    }
    @Synchronized fun snapshot()=entries.values.toList()
    @Synchronized fun isEnabled()=target!=null
    @Synchronized fun forApp(pkg:String):DiscardSnapshot =
        if(target==pkg)DiscardSnapshot(target,entries.values.toList(),queries.values.toList(),dnsEnabled,flows.values.toList(),flowOverflow)
        else DiscardSnapshot(null,emptyList(),emptyList(),false)
}
internal object FirewallState {
    private val mutable=MutableStateFlow(FirewallStatus())
    val state=mutable.asStateFlow()
    fun update(phase:String,target:String?=null,expiresElapsed:Long?=null){mutable.value=FirewallStatus(phase,target,expiresElapsed)}
}

@Suppress("DEPRECATION")
internal fun firewallEligible(context:Context,app:AppEntry):Boolean =
    firewallEligible(context,app.packageName,app.uid,app.signatureSha256,app.lastUpdated)

@Suppress("DEPRECATION")
internal fun firewallEligible(context:Context,pkg:String,uid:Int,signature:String?,updated:Long):Boolean = runCatching {
    val pm=context.packageManager
    val info=pm.getPackageInfo(pkg,PackageManager.GET_SIGNING_CERTIFICATES)
    val a=info.applicationInfo ?: return@runCatching false
    val roles=readProtectedRoles(context)
    val accessibility=context.getSystemService(android.view.accessibility.AccessibilityManager::class.java)
        ?: return@runCatching false
    val activeAccessibility=accessibility.getEnabledAccessibilityServiceList(
        android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK
    ).map { it.resolveInfo.serviceInfo.packageName }
    NativeCore.firewallEligible(
        a.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)!=0,
        pkg in roles.protectedPackages || pkg in activeAccessibility || a.uid % 100000 < 10000,
        roles.complete && a.enabled,
        currentUser(a.uid) && Process.myUid()/100000==0,
        singlePackageUid(pm,a.uid,pkg),
        signature!=null && signingDigest(info)==signature &&
            a.uid==uid && info.lastUpdateTime==updated
    )
}.getOrDefault(false)

/** One explicitly selected ordinary app; discard or bounded selected-host UDP test.
 * No intermediary server, payload logging or automatic restart. */
class LocalFirewallService:VpnService() {
    companion object {
        internal const val START="in.amar.security.firewall.START"
        internal const val STOP="in.amar.security.firewall.STOP"
        private const val CHANNEL="local_firewall"
        private const val NOTIFICATION_ID=4201
        internal fun start(context:Context,app:AppEntry,observe:Boolean,minutes:Int=0,destination:String?=null,transport:String="any",inspectDns:Boolean=false,forwardUdp:Boolean=false,foregroundOnly:Boolean=false,reviewUdpEndpoints:Boolean=false,threatIsolation:Boolean=false) {
            context.startForegroundService(Intent(context,LocalFirewallService::class.java)
                .setAction(START).putExtra("package",app.packageName).putExtra("uid",app.uid)
                .putExtra("signature",app.signatureSha256).putExtra("updated",app.lastUpdated).putExtra("observe",observe).putExtra("minutes",minutes).putExtra("destination",destination).putExtra("transport",transport).putExtra("inspect_dns",inspectDns).putExtra("forward_udp",forwardUdp).putExtra("foreground_only",foregroundOnly).putExtra("review_udp_endpoints",reviewUdpEndpoints).putExtra("threat_isolation",threatIsolation))
        }
    }
    private fun transportMatches(required:String):Boolean=runCatching{
        if(required=="any")return@runCatching true
        val manager=getSystemService(ConnectivityManager::class.java) ?: return@runCatching false
        val network=manager.activeNetwork ?: return@runCatching false
        val caps=manager.getNetworkCapabilities(network) ?: return@runCatching false
        if(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return@runCatching false
        when(required){
            "wifi"->caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            "mobile"->caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)&&!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            else->false
        }
    }.getOrDefault(false)
    @Volatile private var active=false
    @Volatile private var tunnel:ParcelFileDescriptor?=null
    private var worker:Thread?=null
    private var registered=false
    private val packageChanges=object:BroadcastReceiver(){
        override fun onReceive(context:Context,intent:Intent){ finish("Stopped: package configuration changed") }
    }
    override fun onStartCommand(intent:Intent?,flags:Int,startId:Int):Int {
        if(intent?.action==STOP){finish("Stopped");return START_NOT_STICKY}
        if(intent?.action!=START || active){if(!active)finish("Stopped");return START_NOT_STICKY}
        try {
            val pkg=intent.getStringExtra("package") ?: error("Missing package")
            val uid=intent.getIntExtra("uid",-1)
            val signature=intent.getStringExtra("signature") ?: error("Missing signature")
            val updated=intent.getLongExtra("updated",-1)
            val manager=getSystemService(NotificationManager::class.java) ?: error("Notification manager unavailable")
            manager.createNotificationChannel(NotificationChannel(CHANNEL,"Local firewall",NotificationManager.IMPORTANCE_LOW))
            val stop=PendingIntent.getService(this,0,Intent(this,LocalFirewallService::class.java).setAction(STOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val bn=ExperiencePreferences.language(this)=="bn"
            val open=PendingIntent.getActivity(this,4201,Intent(this,MainActivity::class.java).putExtra("open_network_review",true).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            val notification=Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("Amar Secure VPN")
                .setContentText(if(intent.getBooleanExtra("threat_isolation",false)){if(bn)"নির্বাচিত অ্যাপের নেটওয়ার্ক বিচ্ছিন্নকরণ" else "Selected-app network isolation"}else if(bn)"নির্বাচিত নেটওয়ার্ক সেশন" else "Selected network session")
                .setContentIntent(open).setVisibility(Notification.VISIBILITY_PRIVATE)
                .setOngoing(true).setOnlyAlertOnce(true).addAction(Notification.Action.Builder(null,if(bn)"বন্ধ করুন" else "Stop",stop).build()).build()
            if(Build.VERSION.SDK_INT>=34) startForeground(NOTIFICATION_ID,notification,android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(NOTIFICATION_ID,notification)
            val filter=IntentFilter().apply{
                addAction(Intent.ACTION_PACKAGE_ADDED);addAction(Intent.ACTION_PACKAGE_REMOVED)
                addAction(Intent.ACTION_PACKAGE_REPLACED);addAction(Intent.ACTION_PACKAGE_CHANGED)
                addDataScheme("package")
            }
            if(Build.VERSION.SDK_INT>=33) registerReceiver(packageChanges,filter,Context.RECEIVER_NOT_EXPORTED)
            else @Suppress("UnspecifiedRegisterReceiverFlag") registerReceiver(packageChanges,filter)
            registered=true
            val isolation=intent.getBooleanExtra("threat_isolation",false)
            fun targetEligible()=if(isolation)ThreatDataEligibility.allowed(this,pkg,uid,signature,updated) else firewallEligible(this,pkg,uid,signature,updated)
            check(targetEligible()){"Target identity or eligibility changed"}
            check(!GlobalVpnControllerService.status.value.active&&!LocalMonitorService.status.value.active&&!readVpnPolicy(this).startupBlocked){"Existing VPN or policy evidence prevents startup"}
            check(prepare(this)==null){"VPN consent missing"}
            check(!isAlwaysOn && !isLockdownEnabled){"Always-on/lockdown not supported"}
            // Do not establish with an empty app allowlist: Android would route all apps.
            val transport=intent.getStringExtra("transport") ?: "any"
            check(transport in setOf("any","wifi","mobile")&&transportMatches(transport)){"Selected transport unavailable"}
            val destination=intent.getStringExtra("destination")
            val forwardUdp=intent.getBooleanExtra("forward_udp",false)
            if(isolation)check(!forwardUdp&&destination==null&&transport=="any"&&!intent.getBooleanExtra("observe",false)&&!intent.getBooleanExtra("inspect_dns",false)){"Threat isolation must be a full-route discard session"}
            val routes=if(forwardUdp)selectedUdpRoutes(destination ?: error("Numeric hosts required")) ?: error("Invalid numeric hosts") else listOfNotNull(destination?.let{NativeCore.numericHostRoute(it) ?: error("Invalid numeric destination")})
            val foregroundOnly=forwardUdp&&intent.getBooleanExtra("foreground_only",false)
            val reviewUdpEndpoints=forwardUdp&&intent.getBooleanExtra("review_udp_endpoints",false)
            val udpHosts=if(forwardUdp)routes.map{it.substringBefore('/')}else emptyList()
            val network=if(forwardUdp){
                val manager=getSystemService(ConnectivityManager::class.java) ?: error("Network unavailable")
                val active=manager.activeNetwork ?: error("No active network")
                val caps=manager.getNetworkCapabilities(active) ?: error("Network evidence unavailable")
                check(!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                active
            }else null
            val builder=Builder().setSession(if(forwardUdp)"Amar Security UDP test" else "Amar Security local block")
                .addAddress("198.18.0.1",32).addAddress("fd42:616d:6172::1",128)
                .addAllowedApplication(pkg).setBlocking(false)
            if(forwardUdp)builder.setMtu(1500).setUnderlyingNetworks(arrayOf(requireNotNull(network)))
            // Dedicated full discard: direct selected-app DNS into the same
            // discard route rather than inheriting an underlying resolver.
            if(isolation)builder.addDnsServer("198.18.0.1").addDnsServer("fd42:616d:6172::1")
            if(routes.isEmpty())builder.addRoute("0.0.0.0",0).addRoute("::",0)
            else routes.forEach{route->builder.addRoute(route.substringBefore('/'),route.substringAfter('/').toInt())}
            val minutes=intent.getIntExtra("minutes",0)
            check(minutes in setOf(0,15,30,60)&&(!(forwardUdp||intent.getBooleanExtra("observe",false))||minutes!=0)){"Invalid time limit"}
            check(!readVpnPolicy(this).startupBlocked){"VPN conflict or policy changed"}
            check(targetEligible()){"Target identity or eligibility changed"}
            val fd=builder.establish() ?: error("VPN not established")
            tunnel=fd
            val observe=!forwardUdp&&intent.getBooleanExtra("observe",false)
            val deadline=if(minutes==0)null else android.os.SystemClock.elapsedRealtime()+minutes*60000L
            val inspectDns=observe&&intent.getBooleanExtra("inspect_dns",false)
            val evidenceToken=DiscardEvidence.reset(if(observe)pkg else null,inspectDns)
            active=true
            val udpToken=if(forwardUdp)UdpEvidence.begin(pkg,udpHosts.joinToString(", "))else 0L
            FirewallState.update(if(forwardUdp)"Selected-host IPv4/IPv6 UDP forwarding established" else if(routes.isEmpty())"VPN established; selected app routed to discard" else "VPN established; selected host route: "+routes.single(),pkg,deadline)
            worker=Thread({
                val poll=StructPollfd().apply{this.fd=fd.fileDescriptor;events=OsConstants.POLLIN.toShort()}
                val buffer=ByteArray(65575)
                val pollSet=arrayOf(poll)
                var nextSample=0L
                var nextTransportCheck=0L
                var nextEligibilityCheck=0L
                var forwarder:UdpForwarder?=null
                try {
                    if(forwardUdp)forwarder=UdpForwarder(this,pkg,udpHosts,requireNotNull(network),fd.fileDescriptor,udpToken,foregroundOnly,reviewUdpEndpoints)
                    while(active&&tunnel===fd) {
                        val nowElapsed=android.os.SystemClock.elapsedRealtime()
                        if(isolation&&nowElapsed>=nextEligibilityCheck){
                            nextEligibilityCheck=nowElapsed+15000L
                            if(!targetEligible()){
                                android.os.Handler(mainLooper).post{if(active&&tunnel===fd)finish("Stopped: target eligibility changed")}
                                break
                            }
                        }
                        if(transport!="any"&&nowElapsed>=nextTransportCheck){
                            nextTransportCheck=nowElapsed+1000L
                            if(!transportMatches(transport)){
                                android.os.Handler(mainLooper).post{if(active&&tunnel===fd)finish("Stopped: selected transport changed or unavailable")}
                                break
                            }
                        }
                        if(deadline!=null&&android.os.SystemClock.elapsedRealtime()>=deadline){
                            android.os.Handler(mainLooper).post{if(active&&tunnel===fd)finish("Stopped: selected time limit ended")}
                            break
                        }
                        if(active&&tunnel===fd)forwarder?.tick()
                        if(!active||tunnel!==fd)break
                        poll.revents=0
                        if(Os.poll(pollSet,forwarder?.pollTimeoutMs() ?: 1000)<=0)continue
                        if(!active||tunnel!==fd)break
                        if(deadline!=null&&android.os.SystemClock.elapsedRealtime()>=deadline){
                            android.os.Handler(mainLooper).post{if(active&&tunnel===fd)finish("Stopped: selected time limit ended")}
                            break
                        }
                        if(forwardUdp)forwarder?.tick()
                        if(!active||tunnel!==fd)break
                        if(deadline!=null&&android.os.SystemClock.elapsedRealtime()>=deadline){
                            android.os.Handler(mainLooper).post{if(active&&tunnel===fd)finish("Stopped: selected time limit ended")}
                            break
                        }
                        if(poll.revents.toInt() and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL)!=0) error("Tunnel unavailable")
                        try {
                            val n=Os.read(fd.fileDescriptor,buffer,0,buffer.size)
                            if(n<=0)error("Tunnel closed")
                            if(forwardUdp){if(active&&tunnel===fd)forwarder?.submit(buffer,n);buffer.fill(0,0,n)}
                            else if(observe){
                                val now=android.os.SystemClock.elapsedRealtime()
                                if(now>=nextSample){
                                    nextSample=now+250
                                    NativeCore.observedDestination(buffer,n)?.let{DiscardEvidence.add(it,evidenceToken)}
                                    NativeCore.observedFlow(buffer,n)?.let{flow->DiscardEvidence.addFlow(flow,evidenceToken,ownerEvidence(this,buffer,n,uid))}
                                    if(inspectDns)NativeCore.observedDnsQuestion(buffer,n)?.let{DiscardEvidence.addDns(it,evidenceToken)}
                                }
                            }
                        }
                        catch(e:ErrnoException){if(e.errno!=OsConstants.EAGAIN && e.errno!=OsConstants.EINTR)throw e}
                    }
                }catch(_:Exception){if(active) android.os.Handler(mainLooper).post{if(active&&tunnel===fd)finish("Stopped: tunnel unavailable")}}
                finally{forwarder?.close();buffer.fill(0)}
            },"local-vpn-discard").apply{isDaemon=true;start()}
        }catch(_:Exception){finish("Not started: VPN consent, eligibility or setup unavailable")}
        return START_NOT_STICKY
    }
    private fun finish(message:String) {
        active=false
        DiscardEvidence.reset()
        UdpEvidence.clear()
        runCatching{tunnel?.close()};tunnel=null
        if(registered){runCatching{unregisterReceiver(packageChanges)};registered=false}
        worker?.interrupt();worker=null
        FirewallState.update(message)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }
    override fun onRevoke(){android.os.Handler(mainLooper).post{finish("Stopped: VPN authorization revoked")}}
    override fun onDestroy(){
        if(active || tunnel!=null)finish("Stopped")
        else if(registered){runCatching{unregisterReceiver(packageChanges)};registered=false}
        if(FirewallState.state.value.phase=="Starting")FirewallState.update("Stopped before establishment")
        super.onDestroy()
    }
}
