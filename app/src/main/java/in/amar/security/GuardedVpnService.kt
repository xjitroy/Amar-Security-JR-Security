package `in`.amar.security

import android.app.*
import android.content.Context
import android.content.Intent
import android.net.*
import android.os.*
import com.wireguard.config.Config
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.util.concurrent.atomic.AtomicBoolean

/** Experimental, user-selected Normal VPN path. A service-owned TUN remains
 * open across retries of compatible profiles. No unencrypted app socket is
 * opened by this worker. Not Android always-on or a certified kill switch. */
class GuardedVpnService:VpnService(){
    companion object {
        private const val START="guarded.start"
        private const val STOP="guarded.stop"
        private const val CHANNEL="global_vpn"
        private const val ID=7420
        internal fun start(c:Context,country:VpnCountry){
            check(GuardedWireNative.available&&VpnService.prepare(c)==null&&!readVpnPolicy(c).startupBlocked)
            check(!LocalMonitorService.status.value.active&&!GlobalVpnControllerService.status.value.active&&FirewallState.state.value.target==null&&FirewallState.state.value.phase!="Starting")
            c.startForegroundService(Intent(c,GuardedVpnService::class.java).setAction(START).putExtra("country",country.name))
        }
        internal fun stop(c:Context){c.startService(Intent(c,GuardedVpnService::class.java).setAction(STOP))}
    }
    private data class Shape(val addresses:Set<String>,val dns:Set<InetAddress>,val mtu:Int)
    private fun shape(c:Config):Shape {
        val i=c.getInterface()
        return Shape(i.addresses.map{it.address.hostAddress+"/"+it.mask}.toSet(),if(filtering)VpnBrowsingProtection.resolvers(i.addresses.any{it.address is java.net.Inet6Address}).toSet()else i.dnsServers.toSet(),i.mtu.orElse(1420).coerceIn(1280,1420))
    }
    private val stop=AtomicBoolean(false)
    private var filtering=false
    private var monitoring=true
    private var measuredLatency:Long?=null
    private var worker:Thread?=null
    private val cm get()=requireNotNull(getSystemService(ConnectivityManager::class.java))
    private fun notification(s:GlobalVpnStatus):Notification{
        val bn=ExperiencePreferences.language(this)=="bn"
        val pending=PendingIntent.getService(this,7421,Intent(this,GuardedVpnService::class.java).setAction(STOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val open=PendingIntent.getActivity(this,7422,Intent(this,MainActivity::class.java).putExtra("open_network_review",true).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Amar Secure VPN").setContentText(s.country?.label.orEmpty()+" · "+globalVpnPhase(s.phase,bn))
            .setStyle(Notification.BigTextStyle().bigText(s.country?.label.orEmpty()+" · "+globalVpnPhase(s.phase,bn)+"\n"+VpnBrowsingProtection.status(filtering,bn))).setOngoing(true).setOnlyAlertOnce(true).setContentIntent(open)
            .addAction(Notification.Action.Builder(null,if(bn)"বন্ধ করুন" else "Disconnect",pending).build()).build()
    }
    private fun publish(country:VpnCountry,phase:String,attempt:Int,rx:Long?=null,tx:Long?=null){
        val before=GlobalVpnControllerService.status.value
        val s=GlobalVpnStatus(country,phase,attempt,rx,tx,guarded=true,filtering=filtering,monitoring=monitoring,latencyMs=measuredLatency)
        GlobalVpnControllerService.guardedStatus(s)
        if(before.phase!=phase||before.country!=country||before.monitoring!=monitoring)runCatching{getSystemService(NotificationManager::class.java)?.notify(ID,notification(s))}
    }
    override fun onStartCommand(intent:Intent?,flags:Int,startId:Int):Int{
        if(intent?.action==STOP){stop.set(true);if(worker==null)stopSelf();return START_NOT_STICKY}
        if(intent?.action!=START){if(worker==null)stopSelf();return START_NOT_STICKY}
        if(worker!=null)return START_NOT_STICKY
        val country=runCatching{VpnCountry.valueOf(intent.getStringExtra("country").orEmpty())}.getOrNull()
        try{
            check(country!=null&&GlobalVpnControllerService.notificationReady(this))
            startForeground(ID,notification(GlobalVpnStatus(country,"connecting",guarded=true)))
            check(GuardedWireNative.available&&VpnService.prepare(this)==null&&!readVpnPolicy(this).startupBlocked)
            check(!GlobalVpnControllerService.status.value.active&&!LocalMonitorService.status.value.active&&FirewallState.state.value.target==null&&FirewallState.state.value.phase!="Starting")
            val configs=CountryVpnProfiles.usable(country)
            check(configs.isNotEmpty())
            filtering=VpnBrowsingProtection.enabled(this)
            NormalVpnPreferences.load(this)
            monitoring=NormalVpnPreferences.monitoring.value
            stop.set(false);publish(country,"connecting",0)
            worker=Thread({runSession(country,configs)},"guarded-wireguard").apply{start()}
        }catch(_:Exception){
            if(!GlobalVpnControllerService.status.value.active)GlobalVpnControllerService.guardedStatus(GlobalVpnStatus(phase="failed"))
            stopForeground(STOP_FOREGROUND_REMOVE);stopSelf()
        }
        return START_NOT_STICKY
    }
    private fun physical():Network?{
        val active=cm.activeNetwork
        return (listOfNotNull(active)+cm.allNetworks.toList()).distinct().firstOrNull{n->
            cm.getNetworkCapabilities(n)?.let{!it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)&&it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)}==true
        }
    }
    private fun ownedVpn(expected:InetAddress):Network?{
        val n=cm.activeNetwork?:return null
        val c=cm.getNetworkCapabilities(n)?:return null
        return n.takeIf{c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)&&c.ownerUid==android.os.Process.myUid()&&cm.getLinkProperties(it)?.linkAddresses?.any{a->a.address==expected}==true}
    }
    private fun allowed():Boolean=!stop.get()&&VpnService.prepare(this)==null&&GlobalVpnControllerService.notificationReady(this)
    private fun addr(packet:ByteArray,n:Int,source:Boolean):InetAddress?=runCatching{
        val v=(packet[0].toInt() and 255) shr 4
        val start=when(v){4->if(source)12 else 16;6->if(source)8 else 24;else->return null}
        val len=if(v==4)4 else 16
        if(n<start+len)return null
        InetAddress.getByAddress(packet.copyOfRange(start,start+len))
    }.getOrNull()
    private fun establishProfile(config:Config,shape:Shape,net:Network?):ParcelFileDescriptor?{
        val b=Builder().setSession("Amar Secure VPN · Normal").setMtu(shape.mtu).setBlocking(false)
            .addRoute("0.0.0.0",0).addRoute("::",0)
            .setUnderlyingNetworks(if(net!=null)arrayOf(net)else emptyArray<Network>())
        config.getInterface().addresses.forEach{b.addAddress(it.address,it.mask)}
        shape.dns.forEach{b.addDnsServer(it)}
        return b.establish()
    }
    private fun runSession(country:VpnCountry,configs:List<Config>){
        var final="stopped"
        var fd:ParcelFileDescriptor?=null
        val native=GuardedWireNative
        val empty=ByteArray(0)
        val packet=ByteArray(1501)
        val encrypted=ByteBuffer.allocate(2049)
        try{
            val rules=NetworkRuleStore.read(this)
            val feedBlocking=VpnBrowsingProtection.feedBlocking(this)
            // The isolated verifier needs exactly one local IPv4 address.
            val pool=configs.filter{c->c.getInterface().addresses.count{it.address is java.net.Inet4Address}==1&&shape(c).dns.isNotEmpty()}
            val first=pool.firstOrNull()?:error("No verifiable profile")
            var initial=shape(first)
            var locals=first.getInterface().addresses.map{it.address}.toSet()
            var probeAddress=locals.filterIsInstance<java.net.Inet4Address>().single()
            val retry=CountryVpnRetry(pool)
            val net=physical()
            check(allowed()&&!readVpnPolicy(this).startupBlocked)
            val established=establishProfile(first,initial,net)?:error("Cannot establish VPN")
            fd=established
            var io=AndroidTunIo(established.fileDescriptor)
            check(native.open(country.code))
            if(monitoring)LiveNetworkEvidence.begin("normal")else PublicNetworkIntelligence.begin()
            var lastQualification=0L
            var qualifiedNetwork:Network?=null
            var latencies:Map<Config,Long> = emptyMap()
            var nextFeedRefresh=0L
            var attempt=0
            val sampleTimes=linkedMapOf<FlowTuple,Long>()
            var nextStatus=0L
            var retryAt=0L
            val endpointAttempts=mutableMapOf<String,Long>()
            fun discardUntil(deadline:Long){
                while(allowed()&&SystemClock.elapsedRealtime()<deadline){
                    val ready=io.await(true,false,100)
                    if(ready.read){val n=io.read(packet);if(n<0)error("TUN closed");if(n>0)packet.fill(0,0,n)}
                }
            }
            while(allowed()){
                if(retryAt>SystemClock.elapsedRealtime())discardUntil(retryAt)
                if(!allowed())break
                val upstream=physical()
                if(upstream==null){setUnderlyingNetworks(emptyArray<Network>());publish(country,"offline",attempt);discardUntil(SystemClock.elapsedRealtime()+1000);continue}
                setUnderlyingNetworks(arrayOf(upstream))
                if(pool.none{CountryVpnProfiles.isUsable(it)}){
                    native.pause();publish(country,"renewal_required",attempt)
                    discardUntil(SystemClock.elapsedRealtime()+1000L);continue
                }
                if(qualifiedNetwork!=upstream||lastQualification==0L||SystemClock.elapsedRealtime()-lastQualification>=5*60000L){
                    publish(country,"qualifying",0)
                    latencies=WireLatencyQualification.measure(country,pool.filter{CountryVpnProfiles.isUsable(it)},upstream,{protect(it.socket())},{allowed()}){done,total->publish(country,"qualifying",done)}
                    if(!allowed())break
                    qualifiedNetwork=upstream;lastQualification=SystemClock.elapsedRealtime()
                    retry.prioritize(latencies)
                }
                val config=retry.next()?:error("No compatible profile")
                if(!CountryVpnProfiles.isUsable(config))continue
                measuredLatency=latencies[config]
                attempt=(attempt+1).coerceAtMost(Int.MAX_VALUE-1)
                publish(country,"connecting",attempt)
                sampleTimes.clear()
                val desired=shape(config)
                if(desired!=initial){
                    // Previous peer's application gate has been closed by its
                    // attempt finally block. No plaintext forwarding during handover.
                    // Android keeps the old route if establishing the new one fails.
                    native.pause()
                    val replacement=runCatching{establishProfile(config,desired,upstream)}.getOrNull()
                    if(replacement==null){
                        if(!allowed())break
                        retry.recordFailure(config)
                        publish(country,"retrying",attempt)
                        retryAt=SystemClock.elapsedRealtime()+retry.failureDelayMs()
                        continue
                    }
                    val previous=fd
                    val oldIo=io
                    fd=replacement
                    try{
                        io=AndroidTunIo(replacement.fileDescriptor)
                        // Discard queued old-route packets; never replay into another peer.
                        for(i in 0 until 64){
                            val n=runCatching{oldIo.read(packet)}.getOrDefault(-1)
                            if(n<=0)break
                            packet.fill(0,0,n)
                        }
                    }finally{runCatching{previous?.close()}}
                    initial=desired
                    locals=config.getInterface().addresses.map{it.address}.toSet()
                    probeAddress=locals.filterIsInstance<java.net.Inet4Address>().single()
                }
                val peer=config.peers.single()
                val ep=peer.endpoint.orElseThrow()
                // Resolve only the selected provider endpoint through the underlying
                // network; application DNS is never forwarded outside the tunnel.
                val addresses=GuardedEndpointResolver.resolve(upstream,ep.host){allowed()}
                if(!allowed())break
                val endpointKey=ep.host+":"+ep.port
                val cursor=endpointAttempts[endpointKey]?:0L
                endpointAttempts[endpointKey]=if(cursor==Long.MAX_VALUE)0L else cursor+1
                val address=GuardedEndpointResolver.choose(addresses,cursor)
                if(address==null){retry.recordFailure(config);retryAt=SystemClock.elapsedRealtime()+retry.failureDelayMs();continue}
                val secret=config.getInterface().keyPair.privateKey.bytes
                val public=peer.publicKey.bytes
                val psk=peer.preSharedKey.map{it.bytes}.orElse(ByteArray(0))
                val g=try{native.switchPeer(country.code,secret,public,psk,java.security.SecureRandom().nextInt(0x01000000))}
                    finally{secret.fill(0);public.fill(0);psk.fill(0)}
                check(g>0)
                var verified=false
                var rx=0L;var tx=0L
                var probe:GuardedVpnProbe?=null
                var nextTick=0L
                val started=SystemClock.elapsedRealtime()
                var deadline=started+35000L
                var nextCountryCheck=Long.MAX_VALUE
                try{
                    DatagramChannel.open().use{socket->
                        check(protect(socket.socket()))
                        upstream.bindSocket(socket.socket())
                        socket.configureBlocking(false)
                        socket.connect(InetSocketAddress(address,ep.port))
                        val source=address.hostAddress.orEmpty()
                        fun output(out:ByteArray?){
                            check(out!=null&&out.isNotEmpty())
                            try{
                                when(out[0].toInt()){
                                    2->{val n=socket.write(ByteBuffer.wrap(out,1,out.size-1));if(n>0)tx+=n}
                                    3,4->{
                                        val p=out.copyOfRange(1,out.size)
                                        try{
                                            if(addr(p,p.size,false) !in locals)return
                                            if(out[0].toInt()==3){
                                                val f=probe?.flow?.get()?:return
                                                val t=flowTuple(p,p.size)?:return
                                                if(f.generation!=g||t.protocol!=6||t.local!=f.remote||t.remote!=f.local||NativeCore.observedFlow(p,p.size)==null)return
                                            }else if(!verified)return
                                            val n=io.write(p,p.size)
                                            if(n>0&&n!=p.size)error("Short TUN packet")
                                        }finally{p.fill(0)}
                                    }
                                }
                            }finally{out.fill(0)}
                        }
                        output(native.operate(0,g,empty,0,""))
                        while(allowed()){
                            val now=SystemClock.elapsedRealtime()
                            if(!CountryVpnProfiles.isUsable(config))break
                            val wanted=NormalVpnPreferences.monitoring.value
                            if(wanted!=monitoring){
                                LiveNetworkEvidence.end();LiveNetworkEvidence.clear()
                                monitoring=wanted;sampleTimes.clear()
                                if(monitoring)LiveNetworkEvidence.begin("normal")else PublicNetworkIntelligence.begin()
                                nextFeedRefresh=0L
                                publish(country,if(verified)"connected" else "checking_country",attempt,rx,tx)
                            }
                            if(verified&&now>=nextFeedRefresh){
                                PublicNetworkIntelligence.requestRefresh(this,!monitoring)
                                FreeServerRefresh.request()
                                nextFeedRefresh=now+60000L
                            }
                            if(verified&&now>=nextCountryCheck){
                                // Gate application traffic before starting a fresh isolated probe.
                                if(!native.reverify(g))break
                                verified=false
                                probe?.stop();probe=null
                                deadline=now+35000L
                                publish(country,"checking_country",attempt)
                            }
                            if(!verified&&now>=deadline)break
                            if(cm.getNetworkCapabilities(upstream)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)!=true)break
                            if(native.phase()==0||native.phase()==4)break
                            if(native.phase()==2&&probe==null){
                                ownedVpn(probeAddress)?.let{v->probe=GuardedVpnProbe().also{it.start(v,probeAddress,g)};publish(country,"checking_country",attempt)}
                            }
                            val result=probe?.result?.get()
                            if(!verified&&result!=null&&result.generation==g){
                                val observed=result.country
                                if(observed==null||observed!=country.code||!native.confirm(g,observed)){
                                    if(observed!=null)SecurityAlerts.report(this,SimpleFinding("vpn:country-mismatch","VPN exit country mismatch","Selected "+country.label+"; observed "+observed+". Candidate rejected.",category="Security"))
                                    publish(country,if(observed==null)"country_unknown" else "country_mismatch",attempt);break
                                }
                                verified=true;nextCountryCheck=now+5*60*1000L;retry.recordSuccess(config,now-started);publish(country,"connected",attempt,rx,tx)
                            }
                            if(now>=nextTick){output(native.operate(5,g,empty,0,""));nextTick=now+250;if(native.phase()==0)break}
                            for(i in 0 until 32){
                                encrypted.clear()
                                val n=socket.read(encrypted)
                                if(n<=0)break
                                if(n>2048){encrypted.array().fill(0,0,n);continue}
                                rx+=n
                                output(native.operate(3,g,encrypted.array(),n,source))
                                // BoringTun may emit queued datagrams after handshake.
                                for(j in 0 until 8){
                                    val q=native.operate(4,g,empty,0,"")?:error("Native transport stopped")
                                    if(q.firstOrNull()!=2.toByte()){q.fill(0);break}
                                    output(q)
                                }
                                encrypted.array().fill(0,0,n)
                            }
                            val ready=io.await(true,false,15)
                            if(ready.read){
                                val n=io.read(packet)
                                if(n<0)error("TUN closed")
                                if(n>0){
                                    try{
                                        if(n>initial.mtu||addr(packet,n,true) !in locals)continue
                                        val f=probe?.flow?.get()
                                        val t=if(f!=null||verified)flowTuple(packet,n)else null
                                        if(!verified){
                                            if(f!=null&&f.generation==g&&t!=null&&t.protocol==6&&t.local==f.local&&t.remote==f.remote&&NativeCore.observedFlow(packet,n)!=null&&ownerEvidence(this,packet,n,android.os.Process.myUid())==OwnerEvidence.MATCHED)
                                                output(native.operate(2,g,packet,n,""))
                                        }else{
                                            val dnsQuestion=if(t?.protocol==17&&t.remote.port==53)NativeCore.observedDnsQuestion(packet,n) else null
                                            val destination=addr(packet,n,false)
                                            val known=destination!=null&&PublicNetworkIntelligence.blocks(destination.hostAddress.orEmpty(),dnsQuestion)
                                            if((monitoring||known)&&t!=null&&NativeCore.observedFlow(packet,n)!=null){
                                                val last=sampleTimes[t]
                                                if(last==null||now-last>=1000){
                                                    if(sampleTimes.size>=1024)sampleTimes.entries.iterator().let{it.next();it.remove()}
                                                    sampleTimes[t]=now
                                                    LiveNetworkEvidence.observe(this,t.protocol,t.local.address.hostAddress.orEmpty(),t.local.port,t.remote.address.hostAddress.orEmpty(),t.remote.port,n,dnsQuestion.orEmpty(),securityOnly=!monitoring)
                                                }
                                            }else if(monitoring)LiveNetworkEvidence.unsupported()
                                            val feedBlocked=feedBlocking&&known
                                            if(!feedBlocked&&!rules.blocks(destination,dnsQuestion))output(native.operate(1,g,packet,n,""))
                                        }
                                    }finally{packet.fill(0,0,n)}
                                }
                            }
                            if(verified&&now>=nextStatus){if(monitoring)LiveNetworkEvidence.flush();publish(country,"connected",attempt,rx,tx);nextStatus=now+1000}
                        }
                    }
                }catch(_:Exception){/* bounded attempt, no key or endpoint logs */}
                finally{probe?.stop();native.pause();encrypted.array().fill(0);packet.fill(0)}
                if(!allowed())break
                retry.recordFailure(config)
                publish(country,"retrying",attempt)
                retryAt=SystemClock.elapsedRealtime()+retry.failureDelayMs()
            }
            if(!stop.get()&&final!="renewal_required")final="revoked"
        }catch(_:Exception){final="failed"}
        finally{
            runCatching{native.close()}
            packet.fill(0);encrypted.array().fill(0)
            runCatching{fd?.close()}
            LiveNetworkEvidence.end()
            Handler(mainLooper).post{
                worker=null;GlobalVpnControllerService.guardedStatus(GlobalVpnStatus(phase=final))
                stopForeground(STOP_FOREGROUND_REMOVE);stopSelf()
            }
        }
    }
    override fun onRevoke(){stop.set(true);super.onRevoke()}
    override fun onDestroy(){stop.set(true);super.onDestroy()}
}
