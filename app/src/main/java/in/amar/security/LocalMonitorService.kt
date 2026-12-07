package `in`.amar.security

import android.app.*
import android.content.Context
import android.content.Intent
import android.net.*
import android.os.*
import android.content.pm.PackageManager
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal object LocalMonitorNative{
    val available=runCatching{System.loadLibrary("amar_local_monitor")}.isSuccess
    external fun run(fd:Int,service:LocalMonitorService,rules:String):Int
}
internal data class MonitorStatus(val phase:String="idle",val active:Boolean=false)

class LocalMonitorService:VpnService(){
    companion object{
        private const val CHANNEL="local_monitor_v1"
        private const val NOTIFICATION=7423
        private const val START="monitor.start"
        private const val STOP="monitor.stop"
        private val mutable=MutableStateFlow(MonitorStatus())
        internal val status=mutable.asStateFlow()
        internal fun ready(c:Context):Boolean{
            val n=c.getSystemService(NotificationManager::class.java)?:return false
            n.createNotificationChannel(NotificationChannel(CHANNEL,"Amar Secure VPN · Local",NotificationManager.IMPORTANCE_LOW))
            return n.areNotificationsEnabled()&&(n.getNotificationChannel(CHANNEL)?.importance?:NotificationManager.IMPORTANCE_NONE)!=NotificationManager.IMPORTANCE_NONE&&
                (Build.VERSION.SDK_INT<33||c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)==PackageManager.PERMISSION_GRANTED)
        }
        internal fun start(c:Context){
            check(LocalMonitorNative.available&&VpnService.prepare(c)==null&&ready(c)&&!readVpnPolicy(c).startupBlocked)
            check(!GlobalVpnControllerService.status.value.active&&FirewallState.state.value.target==null&&FirewallState.state.value.phase!="Starting")
            c.startForegroundService(Intent(c,LocalMonitorService::class.java).setAction(START))
        }
        internal fun stop(c:Context){c.startService(Intent(c,LocalMonitorService::class.java).setAction(STOP))}
    }
    private val running=AtomicBoolean(false)
    private var filtering=false
    @Volatile private var feedBlocking=false
    @Volatile private var upstream:Network?=null
    @Volatile private var tun:ParcelFileDescriptor?=null
    private var worker:Thread?=null
    private val cm get()=requireNotNull(getSystemService(ConnectivityManager::class.java))
    private fun notification(phase:String):Notification{
        val bn=ExperiencePreferences.language(this)=="bn"
        val open=PendingIntent.getActivity(this,7423,Intent(this,MainActivity::class.java).putExtra("open_network_review",true).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop=PendingIntent.getService(this,7424,Intent(this,LocalMonitorService::class.java).setAction(STOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Amar Secure VPN")
            .setContentText(if(phase=="running"){if(bn)"লোকাল মনিটরিং · সক্রিয়" else "Local Network Monitoring · Active"}else{if(bn)"লোকাল VPN শুরু হচ্ছে" else "Local VPN · Starting"})
            .setStyle(Notification.BigTextStyle().bigText(if(phase=="running")((if(bn)"লোকাল নেটওয়ার্ক মনিটরিং সক্রিয়" else "Local Network Monitoring active")+"\n"+VpnBrowsingProtection.status(filtering,bn))else(if(bn)"শুরু হচ্ছে" else "Starting")))
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_PRIVATE)
            .addAction(Notification.Action.Builder(null,if(bn)"বন্ধ করুন" else "Stop",stop).build()).build()
    }
    override fun onStartCommand(intent:Intent?,flags:Int,startId:Int):Int{
        if(intent?.action==STOP){requestStop();return START_NOT_STICKY}
        if(intent?.action!=START){if(worker==null)stopSelf();return START_NOT_STICKY}
        if(worker!=null)return START_NOT_STICKY
        try{
            check(ready(this))
            startForeground(NOTIFICATION,notification("starting"))
            check(LocalMonitorNative.available&&VpnService.prepare(this)==null&&!readVpnPolicy(this).startupBlocked)
            check(!GlobalVpnControllerService.status.value.active&&FirewallState.state.value.target==null&&FirewallState.state.value.phase!="Starting")
            val net=cm.activeNetwork?:error("No underlying network")
            val caps=cm.getNetworkCapabilities(net)?:error("No network capabilities")
            check(!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
            filtering=VpnBrowsingProtection.enabled(this)
            feedBlocking=VpnBrowsingProtection.feedBlocking(this)
            val dns=if(filtering)VpnBrowsingProtection.resolvers(true) else cm.getLinkProperties(net)?.dnsServers.orEmpty()
            check(dns.isNotEmpty())
            upstream=net
            val builder=Builder().setSession("Amar Secure VPN · Local").setMtu(1500).setBlocking(false)
                .addAddress("10.223.0.2",32).addAddress("fd71:616d:6172::2",128)
                .addRoute("0.0.0.0",0).addRoute("::",0).setUnderlyingNetworks(arrayOf(net))
            dns.forEach{builder.addDnsServer(it)}
            val rules=NetworkRuleStore.read(this).encoded()
            val fd=builder.establish()?:error("VPN establishment failed")
            tun=fd;running.set(true)
            LiveNetworkEvidence.begin("local")
            mutable.value=MonitorStatus("running",true)
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION,notification("running"))
            worker=Thread({
                val result=runCatching{LocalMonitorNative.run(fd.fd,this,rules)}.getOrDefault(-1)
                val wasRunning=running.getAndSet(false)
                runCatching{fd.close()}
                Handler(mainLooper).post{
                    tun=null;worker=null;upstream=null
                    LiveNetworkEvidence.end()
                    mutable.value=MonitorStatus(if(result!=0&&wasRunning)"failed" else "stopped")
                    stopForeground(STOP_FOREGROUND_REMOVE);stopSelf()
                }
            },"local-monitor-native").apply{start()}
        }catch(_:Exception){
            running.set(false);runCatching{tun?.close()};tun=null;upstream=null
            LiveNetworkEvidence.end();mutable.value=MonitorStatus("failed");stopForeground(STOP_FOREGROUND_REMOVE);stopSelf()
        }
        return START_NOT_STICKY
    }
    // JNI callbacks run on the native owner thread. Bind protected sockets to
    // the selected physical network before connect; never expose raw sockets.
    @Suppress("unused") fun nativeRunning():Boolean{
        val net=upstream?:return false
        LiveNetworkEvidence.flush()
        return running.get()&&runCatching{
            VpnService.prepare(this)==null&&ready(this)&&cm.getNetworkCapabilities(net)?.let{!it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)}==true
        }.getOrDefault(false)
    }
    @Suppress("unused") fun nativeProtect(fd:Int):Boolean=runCatching{
        if(!running.get()||fd<0)return false
        val net=upstream?:return false
        if(!protect(fd))return false
        ParcelFileDescriptor.fromFd(fd).use{net.bindSocket(it.fileDescriptor)}
        running.get()
    }.getOrDefault(false)
    @Suppress("unused") fun nativeObservation(proto:Int,src:String,sp:Int,dst:String,dp:Int,bytes:Int,domain:String){
        if(running.get())LiveNetworkEvidence.observe(this,proto,src,sp,dst,dp,bytes,domain)
    }
    @Suppress("unused") fun nativeThreatBlock(ip:String,domain:String):Boolean = running.get()&&feedBlocking&&PublicNetworkIntelligence.blocks(ip,domain.takeIf{it.isNotBlank()})
    @Suppress("unused") fun nativeUnsupported(){LiveNetworkEvidence.unsupported()}
    private fun requestStop(){running.set(false);if(worker==null){runCatching{tun?.close()};stopSelf()}}
    override fun onRevoke(){requestStop();super.onRevoke()}
    override fun onDestroy(){requestStop();super.onDestroy()}
}
