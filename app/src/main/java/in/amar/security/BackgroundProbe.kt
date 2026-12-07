package `in`.amar.security

import org.amar.security.ipc.IBackgroundProbe
import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Process
import android.os.Build
import android.content.pm.PackageManager
import java.io.ByteArrayOutputStream
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku

/** ADB shell-mode service with only fixed RUN_ANY_IN_BACKGROUND commands.
 * Revalidates caller, identity, current role evidence and expected mode before mutation. */
class BackgroundProbeService(private val context: Context) : IBackgroundProbe.Stub() {
    private val appUid = context.applicationInfo.uid
    private fun callerAllowed() = Binder.getCallingUid()==appUid && Process.myUid()==2000 && appUid/100000==0
    private fun validPackage(pkg:String)=pkg.length in 1..255 && pkg.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)*"))
    private fun command(pkg:String,desired:String?=null):String? {
        if(!validPackage(pkg) || (desired!=null && desired !in setOf("allow","ignore")))return null
        val args=mutableListOf("/system/bin/cmd","appops",if(desired==null)"get" else "set","--user","0",pkg,"RUN_ANY_IN_BACKGROUND")
        if(desired!=null)args.add(desired)
        return runBounded(args,8192)
    }
    private fun runBounded(args:List<String>,limit:Int):String? {
        return runCatching {
            val proc=ProcessBuilder(args).redirectErrorStream(true).start()
            try {
                val task=FutureTask<String?> {
                    proc.inputStream.use { input ->
                        val out=ByteArrayOutputStream()
                        val buffer=ByteArray(1024)
                        while(true){
                            val n=input.read(buffer)
                            if(n<0)break
                            if(out.size()+n>limit)return@FutureTask null
                            out.write(buffer,0,n)
                        }
                        out.toString(Charsets.UTF_8.name())
                    }
                }
                Thread(task,"appops-fixed-command").apply{isDaemon=true}.start()
                if(!proc.waitFor(4,TimeUnit.SECONDS) || proc.exitValue()!=0)null else task.get(1,TimeUnit.SECONDS)
            }finally{proc.destroyForcibly()}
        }.getOrNull()
    }
    @Synchronized override fun readBackground(packageName:String):String? {
        if(!callerAllowed())return null
        return command(packageName)
    }
    @Synchronized override fun changeBackground(packageName:String,uid:Int,signature:String,updated:Long,expected:String,desired:String):String {
        if(!callerAllowed() || !validPackage(packageName) || expected !in setOf("allow","ignore") || desired !in setOf("allow","ignore") || expected==desired)return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try {
            if(!firewallEligible(context,packageName,uid,signature,updated))return "REJECTED"
            val before=command(packageName)?.let(NativeCore::writableBackgroundMode)
            if(before!=expected)return "STALE"
            // Check the installed target again immediately before the fixed package-level write.
            if(!firewallEligible(context,packageName,uid,signature,updated))return "REJECTED"
            command(packageName,desired)
            if(!firewallEligible(context,packageName,uid,signature,updated))return "UNCERTAIN"
            val after=command(packageName)?.let(NativeCore::writableBackgroundMode)
            return when(after){desired->"VERIFIED";expected->"UNCHANGED";else->"UNCERTAIN"}
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Suppress("DEPRECATION")
    private fun notificationTarget(pkg:String,uid:Int,signature:String,updated:Long):Boolean=runCatching{
        if(Build.VERSION.SDK_INT<33||!firewallEligible(context,pkg,uid,signature,updated))return@runCatching false
        val p=context.packageManager.getPackageInfo(pkg,PackageManager.GET_PERMISSIONS)
        val app=p.applicationInfo ?: return@runCatching false
        app.uid==uid&&p.lastUpdateTime==updated&&app.targetSdkVersion>=33&&
            "android.permission.POST_NOTIFICATIONS" in p.requestedPermissions.orEmpty()
    }.getOrDefault(false)
    private fun notificationReadback(pkg:String):String? {
        if(Build.VERSION.SDK_INT<33||!validPackage(pkg))return null
        val raw=runBounded(listOf("/system/bin/dumpsys","-t","4","package",pkg),1048576) ?: return null
        val state=NativeCore.writableNotificationState(raw,pkg) ?: return null
        val granted=context.packageManager.checkPermission("android.permission.POST_NOTIFICATIONS",pkg)==PackageManager.PERMISSION_GRANTED
        return state.takeIf{it.substringBefore('|')==if(granted)"on" else "off"}
    }
    @Synchronized override fun readNotifications(packageName:String):String? {
        if(!callerAllowed())return null
        val token=Binder.clearCallingIdentity()
        return try{notificationReadback(packageName)}catch(_:Exception){null}finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changeNotifications(packageName:String,uid:Int,signature:String,updated:Long,expected:String,enable:Boolean):String {
        if(!callerAllowed()||!validPackage(packageName)||expected.length>256)return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!notificationTarget(packageName,uid,signature,updated))return "REJECTED"
            val before=notificationReadback(packageName) ?: return "STALE"
            if(before!=expected)return "STALE"
            val desired=(if(enable)"on" else "off")+"|"+before.substringAfter('|')
            if(desired==before)return "REJECTED"
            if(!notificationTarget(packageName,uid,signature,updated))return "REJECTED"
            // Only the selected notification runtime permission; never clear or override any flags.
            runBounded(listOf("/system/bin/cmd","package",if(enable)"grant" else "revoke","--user","0",
                packageName,"android.permission.POST_NOTIFICATIONS"),8192)
            if(!notificationTarget(packageName,uid,signature,updated))return "UNCERTAIN"
            return when(notificationReadback(packageName)){desired->"VERIFIED";before->"UNCHANGED";else->"UNCERTAIN"}
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun readLifecycle(packageName:String,uid:Int,signature:String,updated:Long):String? {
        if(!callerAllowed()||!validPackage(packageName))return null
        val token=Binder.clearCallingIdentity()
        return try{
            lifecycleState(context,packageName,uid,signature,updated)?.let{"${it.enabledSetting}|${it.stopped}"}
        }finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changeEnabled(packageName:String,uid:Int,signature:String,updated:Long,expected:Int,desired:Int):String {
        if(!callerAllowed()||!validPackage(packageName))return "REJECTED"
        val command=NativeCore.lifecycleTransition(expected,desired) ?: return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            val before=lifecycleState(context,packageName,uid,signature,updated) ?: return "REJECTED"
            if(before.enabledSetting!=expected)return "STALE"
            runBounded(listOf("/system/bin/cmd","package",command,"--user","0",packageName),8192)
            return when(lifecycleState(context,packageName,uid,signature,updated)?.enabledSetting){
                desired->"VERIFIED"
                expected->"UNCHANGED"
                else->"UNCERTAIN"
            }
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun forceStop(packageName:String,uid:Int,signature:String,updated:Long):String {
        if(!callerAllowed()||!validPackage(packageName))return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            val before=lifecycleState(context,packageName,uid,signature,updated) ?: return "REJECTED"
            if(before.enabledSetting !in setOf(0,1))return "REJECTED"
            if(before.stopped)return "ALREADY_STOPPED"
            runBounded(listOf("/system/bin/am","force-stop","--user","0",packageName),8192)
            return if(lifecycleState(context,packageName,uid,signature,updated)?.stopped==true)"STOPPED_FLAG_VERIFIED" else "UNCERTAIN"
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun readNetworkPolicy(packageName:String,uid:Int,signature:String,updated:Long):String?{
        if(!callerAllowed()||!validPackage(packageName))return null
        val token=Binder.clearCallingIdentity()
        try{
            if(!firewallEligible(context,packageName,uid,signature,updated))return null
            val global=runBounded(listOf("/system/bin/cmd","netpolicy","get","restrict-background"),8192) ?: return null
            val allow=runBounded(listOf("/system/bin/cmd","netpolicy","list","restrict-background-whitelist"),65536) ?: return null
            val deny=runBounded(listOf("/system/bin/cmd","netpolicy","list","restrict-background-blacklist"),65536) ?: return null
            if(!firewallEligible(context,packageName,uid,signature,updated))return null
            return NativeCore.networkPolicyEvidence(global,allow,deny,uid)
        }finally{Binder.restoreCallingIdentity(token)}
    }
    @Suppress("DEPRECATION")
    @Synchronized override fun readSpecialAccess(packageName:String,uid:Int,signature:String,updated:Long,operation:Int):String?{
        if(!callerAllowed()||!validPackage(packageName))return null
        val op=when(operation){0->"CAMERA";1->"RECORD_AUDIO";2->"PICTURE_IN_PICTURE";3->"READ_CLIPBOARD";4->"WRITE_CLIPBOARD";else->return null}
        val token=Binder.clearCallingIdentity()
        try{
            fun matches():Boolean=runCatching{
                val p=context.packageManager.getPackageInfo(packageName,PackageManager.GET_SIGNING_CERTIFICATES)
                p.applicationInfo?.uid==uid&&uid in 10000..99999&&p.lastUpdateTime==updated&&signingDigest(p)==signature&&
                    singlePackageUid(context.packageManager,uid,packageName)
            }.getOrDefault(false)
            if(!matches())return null
            val raw=runBounded(listOf("/system/bin/cmd","appops","get","--user","0",packageName,op),8192) ?: return null
            if(!matches())return null
            return NativeCore.specialAccessEvidence(raw,op)
        }finally{Binder.restoreCallingIdentity(token)}
    }
    @Suppress("DEPRECATION")
    @Synchronized override fun readBatteryEvidence(packageName:String,uid:Int,signature:String,updated:Long):String?{
        if(!callerAllowed()||!validPackage(packageName))return null
        val token=Binder.clearCallingIdentity()
        try{
            fun matches():Boolean=runCatching{
                val p=context.packageManager.getPackageInfo(packageName,PackageManager.GET_SIGNING_CERTIFICATES)
                p.applicationInfo?.uid==uid&&uid in 10000..99999&&p.lastUpdateTime==updated&&signingDigest(p)==signature&&
                    singlePackageUid(context.packageManager,uid,packageName)
            }.getOrDefault(false)
            if(!matches())return null
            val raw=runBounded(listOf("/system/bin/dumpsys","-t","3","batterystats","-c","--charged",packageName),1048576) ?: return null
            if(!matches())return null
            return NativeCore.parseBatteryEvidence(raw,uid,updated)
        }finally{Binder.restoreCallingIdentity(token)}
    }
    private fun supportsCacheOnly():Boolean{
        val help=runBounded(listOf("/system/bin/cmd","package","help"),65536) ?: return false
        return help.lineSequence().any{it.trim()=="clear [--user USER_ID] [--cache-only] PACKAGE"}
    }
    @Synchronized override fun cacheOnlySupported():Boolean=callerAllowed()&&supportsCacheOnly()
    @Synchronized override fun clearSelectedStorage(packageName:String,uid:Int,signature:String,updated:Long,cacheOnly:Boolean):String{
        if(!callerAllowed()||!validPackage(packageName))return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!firewallEligible(context,packageName,uid,signature,updated))return "REJECTED"
            if(cacheOnly&&!supportsCacheOnly())return "UNSUPPORTED"
            if(!firewallEligible(context,packageName,uid,signature,updated))return "REJECTED"
            val args=mutableListOf("/system/bin/cmd","package","clear","--user","0")
            if(cacheOnly)args.add("--cache-only")
            args.add(packageName)
            val response=runBounded(args,8192)
            if(!firewallEligible(context,packageName,uid,signature,updated))return "UNCERTAIN"
            return if(response?.trim()=="Success")"OS_REPORTED_SUCCESS" else "UNCERTAIN"
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    private fun standbyEligible(pkg:String,uid:Int,signature:String,updated:Long):Boolean=runCatching{
        Build.VERSION.SDK_INT>=31&&firewallEligible(context,pkg,uid,signature,updated)&&
            context.getSystemService(android.os.PowerManager::class.java)?.isIgnoringBatteryOptimizations(pkg)==false
    }.getOrDefault(false)
    private fun standbyRead(pkg:String):Int?=
        runBounded(listOf("/system/bin/am","get-standby-bucket","--user","0",pkg),8192)?.let(NativeCore::reportedStandby)
    @Synchronized override fun readStandby(packageName:String,uid:Int,signature:String,updated:Long):Int{
        if(!callerAllowed()||!validPackage(packageName))return -1
        val token=Binder.clearCallingIdentity()
        try{
            if(!standbyEligible(packageName,uid,signature,updated))return -1
            val state=standbyRead(packageName) ?: return -1
            return if(standbyEligible(packageName,uid,signature,updated))state else -1
        }finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changeStandby(packageName:String,uid:Int,signature:String,updated:Long,expected:Int,desired:Int):String{
        if(!callerAllowed()||!validPackage(packageName))return "REJECTED"
        val command=NativeCore.standbyCommand(expected,desired) ?: return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!standbyEligible(packageName,uid,signature,updated))return "REJECTED"
            if(standbyRead(packageName)!=expected)return "STALE"
            if(!standbyEligible(packageName,uid,signature,updated))return "REJECTED"
            runBounded(listOf("/system/bin/am","set-standby-bucket","--user","0",packageName,command),8192)
            if(!standbyEligible(packageName,uid,signature,updated))return "UNCERTAIN"
            return when(standbyRead(packageName)){desired->"VERIFIED";expected->"UNCHANGED";else->"UNCERTAIN"}
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    private fun sensorName(sensor:Int):String?=when(sensor){0->"android.permission.CAMERA";1->"android.permission.RECORD_AUDIO";else->null}
    @Suppress("DEPRECATION")
    private fun sensorEligible(pkg:String,uid:Int,signature:String,updated:Long,permission:String):Boolean=runCatching{
        if(!firewallEligible(context,pkg,uid,signature,updated))return@runCatching false
        val pm=context.packageManager
        val info=pm.getPackageInfo(pkg,PackageManager.GET_PERMISSIONS)
        val metadata=pm.getPermissionInfo(permission,0)
        info.applicationInfo?.targetSdkVersion?.let{it>=23}==true&&
            permission in info.requestedPermissions.orEmpty()&&metadata.packageName=="android"&&
            metadata.protection==android.content.pm.PermissionInfo.PROTECTION_DANGEROUS&&metadata.protectionFlags==0
    }.getOrDefault(false)
    private fun sensorRead(pkg:String,permission:String):String?{
        val raw=runBounded(listOf("/system/bin/dumpsys","-t","4","package",pkg),1048576) ?: return null
        val state=NativeCore.sensorGrantEvidence(raw,pkg,permission) ?: return null
        val granted=context.packageManager.checkPermission(permission,pkg)==PackageManager.PERMISSION_GRANTED
        return state.takeIf{it.substringBefore('|')==if(granted)"on"else "off"}
    }
    @Synchronized override fun readSensorGrant(packageName:String,uid:Int,signature:String,updated:Long,sensor:Int):String?{
        if(!callerAllowed()||!validPackage(packageName))return null
        val permission=sensorName(sensor) ?: return null
        val token=Binder.clearCallingIdentity()
        try{
            if(!sensorEligible(packageName,uid,signature,updated,permission))return null
            val state=sensorRead(packageName,permission)
            return state.takeIf{sensorEligible(packageName,uid,signature,updated,permission)}
        }finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changeSensorGrant(packageName:String,uid:Int,signature:String,updated:Long,sensor:Int,expected:String,enable:Boolean):String{
        if(!callerAllowed()||!validPackage(packageName)||expected.length>256)return "REJECTED"
        val permission=sensorName(sensor) ?: return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!sensorEligible(packageName,uid,signature,updated,permission))return "REJECTED"
            val before=sensorRead(packageName,permission) ?: return "STALE"
            if(before!=expected)return "STALE"
            val desired=(if(enable)"on"else "off")+"|"+before.substringAfter('|')
            if(desired==before)return "REJECTED"
            if(!sensorEligible(packageName,uid,signature,updated,permission))return "REJECTED"
            runBounded(listOf("/system/bin/cmd","package",if(enable)"grant"else "revoke","--user","0",packageName,permission),8192)
            if(!sensorEligible(packageName,uid,signature,updated,permission))return "UNCERTAIN"
            return when(sensorRead(packageName,permission)){desired->"VERIFIED";before->"UNCHANGED";else->"UNCERTAIN"}
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun restoreRetained(packageName:String,uid:Int,signature:String,updated:Long,version:Long):String{
        if(!callerAllowed()||!validPackage(packageName))return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!canRestoreRetained(context,packageName,uid,signature,updated,version))return "REJECTED"
            runBounded(listOf("/system/bin/cmd","package","install-existing","--user","0",packageName),8192)
            return when(retainedIdentity(context,packageName,uid,signature,updated,version)){
                true->"VERIFIED"
                false->"UNCHANGED"
                null->"UNCERTAIN"
            }
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    private fun systemTrialEligible(pkg:String,uid:Int,sig:String,updated:Long):Boolean=
        context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE!=0 &&
            reviewSystemApp(context,pkg,uid,sig,updated).candidate
    @Synchronized override fun readSystemTrial(packageName:String,uid:Int,signature:String,updated:Long):String?{
        if(!callerAllowed()||!validPackage(packageName))return null
        val token=Binder.clearCallingIdentity()
        try{
            if(!systemTrialEligible(packageName,uid,signature,updated))return null
            val state=command(packageName)?.let(NativeCore::systemTrialEvidence)
            return state.takeIf{systemTrialEligible(packageName,uid,signature,updated)}
        }finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changeSystemTrial(packageName:String,uid:Int,signature:String,updated:Long,restrict:Boolean):String{
        if(!callerAllowed()||!validPackage(packageName))return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!systemTrialEligible(packageName,uid,signature,updated))return "REJECTED"
            val before=if(restrict)"default_allow"else "ignore"
            val after=if(restrict)"ignore"else "default_allow"
            if(command(packageName)?.let(NativeCore::systemTrialEvidence)!=before)return "STALE"
            if(!systemTrialEligible(packageName,uid,signature,updated))return "REJECTED"
            runBounded(listOf("/system/bin/cmd","appops","set","--user","0",packageName,"RUN_ANY_IN_BACKGROUND",if(restrict)"ignore"else "default"),8192)
            if(!systemTrialEligible(packageName,uid,signature,updated))return "UNCERTAIN"
            return when(command(packageName)?.let(NativeCore::systemTrialEvidence)){after->"VERIFIED";before->"UNCHANGED";else->"UNCERTAIN"}
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun removeSystemTrial(packageName:String,uid:Int,signature:String,updated:Long,version:Long):String{
        if(!callerAllowed()||!validPackage(packageName)||version<0)return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!canTrialRemove(context,packageName,uid,signature,updated,version))return "REJECTED"
            // Require known default AppOps so removal cannot destroy a pending restriction trial.
            if(command(packageName)?.let(NativeCore::systemTrialEvidence)!="default_allow")return "REJECTED"
            if(!canTrialRemove(context,packageName,uid,signature,updated,version))return "REJECTED"
            runBounded(listOf("/system/bin/cmd","package","uninstall","-k","--user","0","--versionCode",version.toString(),packageName),8192)
            return when(retainedIdentity(context,packageName,uid,signature,updated,version)){
                false->"VERIFIED"
                true->"UNCHANGED"
                null->"UNCERTAIN"
            }
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changePrivateDns(expected:String,desired:String):String{
        if(!callerAllowed())return "REJECTED"
        val before=DnsState.parse(expected) ?: return "REJECTED"
        val after=DnsState.parse(desired) ?: return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            if(!dnsMayWrite(context))return "REJECTED"
            if(readDnsState(context)!=before)return "STALE"
            var actual=before
            for((key,next) in dnsSteps(before,after)){
                if(!dnsMayWrite(context)||readDnsState(context)!=actual)return "UNCERTAIN"
                val value=if(key=="private_dns_mode")next.mode else next.host
                val args=if(value==null)listOf("/system/bin/settings","delete","global",key)
                    else listOf("/system/bin/settings","put","global",key,value)
                runBounded(args,8192)
                val state=readDnsState(context)
                if(state!=next)return if(state==before)"UNCHANGED"else "UNCERTAIN"
                actual=next
            }
            return if(readDnsState(context)==after)"VERIFIED"else "UNCERTAIN"
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    // AOSP per-user shell interface. No global hibernation, permission reset,
    // device-config change, or guessed OEM command. Mutations are debug qualification only.
    private fun hibernationEligible(pkg:String,uid:Int,sig:String,updated:Long):Boolean =
        standbyEligible(pkg,uid,sig,updated)&&
            lifecycleState(context,pkg,uid,sig,updated)?.enabledSetting in setOf(0,1)
    private fun hibernationRead(pkg:String):Boolean? =
        parseHibernationState(runBounded(listOf("/system/bin/cmd","app_hibernation","get-state","--user","0",pkg),8192))
    @Synchronized override fun readHibernation(packageName:String,uid:Int,signature:String,updated:Long):String?{
        if(!callerAllowed()||!validPackage(packageName))return null
        val token=Binder.clearCallingIdentity()
        try{
            if(!hibernationEligible(packageName,uid,signature,updated))return null
            val state=hibernationRead(packageName) ?: return null
            return state.toString().takeIf{hibernationEligible(packageName,uid,signature,updated)}
        }catch(_:Exception){return null}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changeHibernation(packageName:String,uid:Int,signature:String,updated:Long,expected:Boolean,desired:Boolean):String{
        if(!callerAllowed()||!validPackage(packageName)||expected==desired||
            context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE==0)return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            fun eligible()=hibernationEligible(packageName,uid,signature,updated)&&
                (!desired||standbyRead(packageName) in setOf(40,45))
            if(!eligible())return "REJECTED"
            if(hibernationRead(packageName)!=expected)return "STALE"
            if(!eligible())return "REJECTED"
            val command=runBounded(listOf("/system/bin/cmd","app_hibernation","set-state","--user","0",packageName,desired.toString()),8192)
            if(!hibernationEligible(packageName,uid,signature,updated))return "UNCERTAIN"
            val actual=hibernationRead(packageName)
            return when{
                actual==desired&&command!=null->"VERIFIED"
                actual==expected->"UNCHANGED"
                else->"UNCERTAIN"
            }
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    // Fixed AOSP operations; never infer OEM equivalence or bypass protected roles.
    private fun simpleEligible(pkg:String,uid:Int,sig:String,updated:Long,kind:Int):Boolean =
        kind in 0..1 && (if(kind==1)ThreatDataEligibility.allowed(context,pkg,uid,sig,updated) else firewallEligible(context,pkg,uid,sig,updated)) &&
        (kind!=0||singlePrimaryUser(runBounded(listOf("/system/bin/pm","list","users"),8192)))
    private fun simplePower(pkg:String,uid:Int):String? {
        val mode=command(pkg)?.let(NativeCore::writableBackgroundMode) ?: return null
        val whitelist=runBounded(listOf("/system/bin/cmd","deviceidle","whitelist"),65536) ?: return null
        val user=readUserBatteryExemption(whitelist,pkg,uid) ?: return null
        val effective=batteryExemption(context,pkg) ?: return null
        return if(user!=effective)null else when {
            mode=="ignore"&&!effective->"restricted"
            mode=="allow"&&!effective->"smart"
            mode=="allow"&&effective->"always"
            else->null
        }
    }
    private fun simpleData(uid:Int):String?{
        val global=runBounded(listOf("/system/bin/cmd","netpolicy","get","restrict-background"),8192) ?: return null
        val allow=runBounded(listOf("/system/bin/cmd","netpolicy","list","restrict-background-whitelist"),65536) ?: return null
        val deny=runBounded(listOf("/system/bin/cmd","netpolicy","list","restrict-background-blacklist"),65536) ?: return null
        return parseSimpleData(NativeCore.networkPolicyEvidence(global,allow,deny,uid))
    }
    private fun simpleRead(pkg:String,uid:Int,kind:Int):String?=if(kind==0)simplePower(pkg,uid)else simpleData(uid)
    @Synchronized override fun readSimplePolicy(packageName:String,uid:Int,signature:String,updated:Long,kind:Int):String?{
        if(!callerAllowed()||!validPackage(packageName))return null
        val token=Binder.clearCallingIdentity()
        try{
            if(!simpleEligible(packageName,uid,signature,updated,kind))return null
            val state=simpleRead(packageName,uid,kind)
            return state.takeIf{simpleEligible(packageName,uid,signature,updated,kind)}
        }catch(_:Exception){return null}
        finally{Binder.restoreCallingIdentity(token)}
    }
    @Synchronized override fun changeSimplePolicy(packageName:String,uid:Int,signature:String,updated:Long,kind:Int,expected:String,desired:String):String{
        if(!callerAllowed()||!validPackage(packageName)||!validSimpleState(kind,expected)||!validSimpleState(kind,desired)||expected==desired)return "REJECTED"
        val token=Binder.clearCallingIdentity()
        try{
            fun eligible()=simpleEligible(packageName,uid,signature,updated,kind)
            if(!eligible())return "REJECTED"
            if(simpleRead(packageName,uid,kind)!=expected)return "STALE"
            if(!eligible())return "REJECTED"
            if(kind==0){
                var state=expected
                if(state=="always"){
                    runBounded(listOf("/system/bin/cmd","deviceidle","whitelist","-"+packageName),8192)
                    if(!eligible()||simplePower(packageName,uid)!="smart")return "UNCERTAIN"
                    state="smart"
                }
                if(state=="restricted"&&desired!="restricted"){
                    command(packageName,"allow")
                    if(!eligible()||simplePower(packageName,uid)!="smart")return "UNCERTAIN"
                    state="smart"
                }
                if(state!=desired){
                    if(!eligible()||simplePower(packageName,uid)!=state)return "UNCERTAIN"
                    if(desired=="restricted")command(packageName,"ignore")
                    else if(desired=="always")runBounded(listOf("/system/bin/cmd","deviceidle","whitelist","+"+packageName),8192)
                }
            }else{
                // Remove only our known list membership first. Do not change global Data Saver.
                if(expected!="default"){
                    val list=if(expected=="blocked")"restrict-background-blacklist" else "restrict-background-whitelist"
                    runBounded(listOf("/system/bin/cmd","netpolicy","remove",list,uid.toString()),8192)
                    if(!eligible()||simpleData(uid)!="default")return "UNCERTAIN"
                }
                if(desired!="default"){
                    if(!eligible()||simpleData(uid)!="default")return "UNCERTAIN"
                    val list=if(desired=="blocked")"restrict-background-blacklist" else "restrict-background-whitelist"
                    runBounded(listOf("/system/bin/cmd","netpolicy","add",list,uid.toString()),8192)
                }
            }
            if(!eligible())return "UNCERTAIN"
            return when(simpleRead(packageName,uid,kind)){desired->"VERIFIED";expected->"UNCHANGED";else->"UNCERTAIN"}
        }catch(_:Exception){return "UNCERTAIN"}
        finally{Binder.restoreCallingIdentity(token)}
    }
    override fun destroy() {
        if(Binder.getCallingUid()==appUid || Binder.getCallingUid()==2000 || Binder.getCallingUid()==0)kotlin.system.exitProcess(0)
    }
}

private val connectionMutex=Mutex()
internal suspend fun <T> withBackgroundService(context:Context,action:suspend (IBackgroundProbe)->T):T? = connectionMutex.withLock {
    if(Process.myUid()/100000!=0 || ShizukuSetup.state(context)!=ShizukuState.READY)return@withLock null
    if(!runCatching{Shizuku.getUid()==2000 && Shizuku.getVersion()>=13}.getOrDefault(false))return@withLock null
    val result=CompletableDeferred<IBackgroundProbe?>()
    val args=Shizuku.UserServiceArgs(ComponentName(context,BackgroundProbeService::class.java))
        .daemon(false).processNameSuffix("background_probe").tag("background_probe").version(18)
    val connection=object:ServiceConnection{
        override fun onServiceConnected(name:ComponentName,binder:IBinder){result.complete(IBackgroundProbe.Stub.asInterface(binder))}
        override fun onServiceDisconnected(name:ComponentName){result.complete(null)}
    }
    try {
        Shizuku.bindUserService(args,connection)
        val service=withTimeoutOrNull(8000){result.await()} ?: return@withLock null
        withContext(Dispatchers.IO){action(service)}
    }catch(e:kotlinx.coroutines.CancellationException){throw e}
    catch(_:Exception){null}
    finally{withContext(NonCancellable + Dispatchers.Main.immediate){runCatching{Shizuku.unbindUserService(args,connection,true)}}}
}
internal suspend fun probeBackground(context:Context,app:AppEntry):String {
    if(!currentUser(app.uid))return "Other user/profile not supported"
    if(ShizukuSetup.state(context)!=ShizukuState.READY)return "Start and authorize Shizuku first"
    return withBackgroundService(context){service->
        service.readBackground(app.packageName)?.let(NativeCore::backgroundEvidence)
    } ?: "Background AppOps unavailable or unrecognized"
}
