package `in`.amar.security

import org.amar.security.ipc.IBackgroundProbe
import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Process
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
        return runCatching {
            val args=mutableListOf("/system/bin/cmd","appops",if(desired==null)"get" else "set","--user","0",pkg,"RUN_ANY_IN_BACKGROUND")
            if(desired!=null)args.add(desired)
            val proc=ProcessBuilder(args).redirectErrorStream(true).start()
            try {
                val task=FutureTask<String?> {
                    proc.inputStream.use { input ->
                        val out=ByteArrayOutputStream()
                        val buffer=ByteArray(1024)
                        while(true){
                            val n=input.read(buffer)
                            if(n<0)break
                            if(out.size()+n>8192)return@FutureTask null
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
        .daemon(false).processNameSuffix("background_probe").tag("background_probe").version(2)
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
