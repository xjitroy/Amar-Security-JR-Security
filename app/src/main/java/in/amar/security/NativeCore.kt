package `in`.amar.security
object NativeCore {
    private external fun packetFlow(raw:ByteArray,length:Int):String?
    internal fun observedFlow(raw:ByteArray,length:Int):String?=if(loaded)runCatching{packetFlow(raw,length)}.getOrNull()else null
    private external fun freeSpaceBudget(total:Long,available:Long):Long
    private external fun freeSpaceChunk(total:Long,available:Long,remaining:Long):Int
    internal fun wipeBudget(total:Long,available:Long):Long? = if(loaded)runCatching{freeSpaceBudget(total,available)}.getOrNull()?.takeIf{it>=0}else null
    internal fun wipeChunk(total:Long,available:Long,remaining:Long):Int? = if(loaded)runCatching{freeSpaceChunk(total,available,remaining)}.getOrNull()?.takeIf{it>=0}else null
    private external fun behaviorFlags(service:Long,bytes:Long,posts:Long,window:Long):Int
    fun observedBehavior(service:Long?,bytes:Long?,posts:Long?,window:Long?):Int? =
        if(loaded)runCatching{behaviorFlags(service?:-1L,bytes?:-1L,posts?:-1L,window?:-1L)}.getOrNull()else null
    private external fun batteryRate(mah:Double,window:Long):Double
    fun observedBatteryRate(mah:Double,window:Long):Double? =
        if(loaded)runCatching{batteryRate(mah,window)}.getOrNull()?.takeIf{it.isFinite()&&it>=0}else null
    private val loaded = runCatching { System.loadLibrary("amar_security") }.isSuccess
    private external fun reversibleBackgroundMode(raw:String):String?
    fun writableBackgroundMode(raw:String):String? =
        if(loaded) runCatching { reversibleBackgroundMode(raw) }.getOrNull() else null
    private external fun readAppOps(raw: String): String?
    fun backgroundEvidence(raw: String): String? =
        if (loaded) runCatching { readAppOps(raw) }.getOrNull() else null
    private external fun profileAdvice(profile:String, packageName:String, protectedRole:Boolean, system:Boolean, useMs:Long):String?
    fun profile(profile:String, packageName:String, protectedRole:Boolean, system:Boolean, useMs:Long?):String? =
        if(loaded) runCatching { profileAdvice(profile,packageName,protectedRole,system,useMs ?: -1L) }.getOrNull() else null
    private external fun snapshotValid(raw:String):Boolean
    private external fun snapshotDiff(old:String,new:String):String?
    fun validSnapshot(raw:String):Boolean = loaded && runCatching { snapshotValid(raw) }.getOrDefault(false)
    fun compareSnapshots(old:String,new:String):String? = if(loaded) runCatching { snapshotDiff(old,new) }.getOrNull() else null
    private external fun firewallCheck(system:Boolean, protectedRole:Boolean, complete:Boolean, current:Boolean, single:Boolean, identity:Boolean):Boolean
    fun firewallEligible(system:Boolean, protectedRole:Boolean, complete:Boolean, current:Boolean, single:Boolean, identity:Boolean):Boolean =
        loaded && runCatching { firewallCheck(system,protectedRole,complete,current,single,identity) }.getOrDefault(false)
    private external fun networkTotals(values:LongArray):LongArray?
    fun aggregateNetwork(values:LongArray):LongArray? =
        if(loaded)runCatching{networkTotals(values)}.getOrNull() else null
    private external fun powerAnalysis(current:String,previous:String?):String?
    fun analyzePower(current:String,previous:String?):String? =
        if(loaded)runCatching{powerAnalysis(current,previous)}.getOrNull() else null
    private external fun profileTarget(profile:String,packageName:String,protectedRole:Boolean,system:Boolean,useMs:Long):String?
    fun profileAospMode(profile:String,app:AppEntry,useMs:Long?):String? =
        if(loaded)runCatching{profileTarget(profile,app.packageName,app.protectionStatus?.startsWith("Protected")!=false,app.system,useMs ?: -1L)}.getOrNull() else null
    private external fun notificationState(raw:String,packageName:String):String?
    fun writableNotificationState(raw:String,packageName:String):String? =
        if(loaded)runCatching{notificationState(raw,packageName)}.getOrNull() else null
    private external fun automationDecision(rule:String,sample:String):String?
    fun evaluateAutomation(rule:String,sample:String):String? =
        if(loaded)runCatching{automationDecision(rule,sample)}.getOrNull() else null
    private external fun lifecycleCommand(before:Int,after:Int):String?
    fun lifecycleTransition(before:Int,after:Int):String?=if(loaded)runCatching{lifecycleCommand(before,after)}.getOrNull() else null
    private external fun networkPolicy(global:String,allow:String,deny:String,uid:Int):String?
    fun networkPolicyEvidence(global:String,allow:String,deny:String,uid:Int):String?=
        if(loaded)runCatching{networkPolicy(global,allow,deny,uid)}.getOrNull() else null
    private external fun specialAccess(raw:String,op:String):String?
    fun specialAccessEvidence(raw:String,op:String):String?=if(loaded)runCatching{specialAccess(raw,op)}.getOrNull() else null
    private external fun packetDestination(raw:ByteArray,length:Int):String?
    fun observedDestination(raw:ByteArray,length:Int):String?=if(loaded)runCatching{packetDestination(raw,length)}.getOrNull() else null
    private external fun batteryEvidence(raw:String,uid:Int,updated:Long):String?
    fun parseBatteryEvidence(raw:String,uid:Int,updated:Long):String?=
        if(loaded)runCatching{batteryEvidence(raw,uid,updated)}.getOrNull()else null
    private external fun uploadReview(previous:Long,recent:Long):String?
    fun compareUpload(previous:Long,recent:Long):String?=if(loaded)runCatching{uploadReview(previous,recent)}.getOrNull()else null
    private external fun privacyReview(raw:String,accessibility:Boolean,admin:Boolean,listener:Boolean):String?
    fun reviewPrivacy(grants:List<String>,accessibility:Boolean,admin:Boolean,listener:Boolean):String? =
        if(loaded)runCatching{privacyReview(grants.joinToString("\n"),accessibility,admin,listener)}.getOrNull() else null
    private external fun indicatorReview(raw:String,evidence:String,now:Long):String?
    fun matchIndicators(raw:String,evidence:String,now:Long):String?=
        if(loaded)runCatching{indicatorReview(raw,evidence,now)}.getOrNull()else null
    private external fun hostRoute(raw:String):String?
    fun numericHostRoute(raw:String):String?=if(loaded)runCatching{hostRoute(raw)}.getOrNull()else null
    private external fun dnsQuestion(raw:ByteArray,length:Int):String?
    fun observedDnsQuestion(raw:ByteArray,length:Int):String?=if(loaded)runCatching{dnsQuestion(raw,length)}.getOrNull()else null
    private external fun standbyBucket(raw:String):Int
    private external fun standbyTransition(before:Int,after:Int):String?
    fun reportedStandby(raw:String):Int?=if(loaded)runCatching{standbyBucket(raw).takeIf{it>=0}}.getOrNull()else null
    fun standbyCommand(before:Int,after:Int):String?=if(loaded)runCatching{standbyTransition(before,after)}.getOrNull()else null
    private external fun sensorPermissionState(raw:String,pkg:String,permission:String):String?
    fun sensorGrantEvidence(raw:String,pkg:String,permission:String):String?=
        if(loaded)runCatching{sensorPermissionState(raw,pkg,permission)}.getOrNull()else null
    private external fun udpRequest(raw:ByteArray,length:Int):Int
    private external fun udpReply(remote:ByteArray,sourcePort:Int,destPort:Int,raw:ByteArray,length:Int):ByteArray?
    fun udpPort(raw:ByteArray,length:Int):Int=if(loaded)runCatching{udpRequest(raw,length)}.getOrDefault(0)else 0
    fun udpResponse(remote:ByteArray,sourcePort:Int,destPort:Int,raw:ByteArray,length:Int):ByteArray?=
        if(loaded)runCatching{udpReply(remote,sourcePort,destPort,raw,length)}.getOrNull()else null
    private external fun systemTrialState(raw:String):String?
    fun systemTrialEvidence(raw:String):String?=if(loaded)runCatching{systemTrialState(raw)}.getOrNull()else null
    private external fun audit(debug: Boolean, sdk: Int, permissions: String): String?
    private external fun suggestion(packageName: String): String?
    private external fun classify(system:Boolean, protectedRole:Boolean, coreUid:Boolean, currentUser:Boolean, singleUid:Boolean, signingKnown:Boolean, rolesComplete:Boolean): String?
    fun findings(debug: Boolean, sdk: Int, permissions: List<String>): String? =
        if (loaded) runCatching { audit(debug, sdk, permissions.joinToString("\n")) }.getOrNull() else null
    fun protection(system:Boolean, protectedRole:Boolean, coreUid:Boolean, currentUser:Boolean, singleUid:Boolean, signingKnown:Boolean, rolesComplete:Boolean): String? =
        if (loaded) runCatching { classify(system, protectedRole, coreUid, currentUser, singleUid, signingKnown, rolesComplete) }.getOrNull() else null
    fun recommendation(packageName: String): String? =
        if (loaded) runCatching { suggestion(packageName) }.getOrNull() else null

    private external fun tcpAdmissionOpen(hosts:String,now:Long):Long
    private external fun tcpAdmissionPacket(token:Long,raw:ByteArray,length:Int,now:Long):IntArray?
    private external fun tcpAdmissionExpire(token:Long,now:Long):IntArray?
    private external fun tcpAdmissionUpdate(token:Long,host:Int,local:Int,remote:Int,now:Long,remove:Boolean):Boolean
    private external fun tcpAdmissionClose(token:Long):Boolean
    internal fun openTcpAdmission(hosts:String,now:Long):Long =
        if(loaded)runCatching{tcpAdmissionOpen(hosts,now)}.getOrDefault(0L)else 0L
    internal fun admitTcp(token:Long,raw:ByteArray,length:Int,now:Long):IntArray? =
        if(loaded)runCatching{tcpAdmissionPacket(token,raw,length,now)}.getOrNull()else null
    internal fun expireTcp(token:Long,now:Long):IntArray? =
        if(loaded)runCatching{tcpAdmissionExpire(token,now)}.getOrNull()else null
    internal fun updateTcp(token:Long,key:ProtectedTcpSockets.Key,now:Long,remove:Boolean):Boolean =
        loaded && runCatching{tcpAdmissionUpdate(token,key.hostIndex,key.localPort,key.remotePort,now,remove)}.getOrDefault(false)
    internal fun closeTcpAdmission(token:Long):Boolean =
        loaded && runCatching{tcpAdmissionClose(token)}.getOrDefault(false)
}
