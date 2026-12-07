package `in`.amar.security

import android.app.*
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class ScanSession(val running:Boolean=false,val done:Int=0,val total:Int=0,
    val phase:String="idle",val result:SimpleScanResult?=null,val scheduled:Boolean=false)
internal object ForegroundScanState{
    private val mutable=MutableStateFlow(ScanSession())
    val state=mutable.asStateFlow()
    @Synchronized fun start(c:Context):Boolean{
        if(mutable.value.running)return true
        if(!FullScanGate.acquire("manual"))return false
        mutable.value=ScanSession(running=true,phase="preparing",result=mutable.value.result)
        return runCatching{c.startForegroundService(Intent(c,ForegroundSecurityScan::class.java).setAction("scan.start"));true}
            .getOrElse{FullScanGate.release("manual");mutable.value=mutable.value.copy(running=false,phase="failed");false}
    }
    internal fun update(s:ScanSession){mutable.value=s}
    fun cancel(c:Context){runCatching{c.startService(Intent(c,ForegroundSecurityScan::class.java).setAction("scan.cancel"))}}
}
internal fun scanPhaseText(phase:String,bn:Boolean):String=when(phase){
    "preparing"->if(bn)"অ্যাপের তালিকা প্রস্তুত হচ্ছে" else "Preparing app inventory"
    "apps"->if(bn)"অ্যাপ যাচাই চলছে" else "Checking apps"
    "hash"->if(bn)"APK fingerprint যাচাই চলছে" else "Checking APK fingerprints"
    "pattern"->if(bn)"Malware pattern যাচাই চলছে" else "Checking malware patterns"
    "battery"->if(bn)"ব্যাটারি তথ্য যাচাই চলছে" else "Reviewing battery evidence"
    "complete"->if(bn)"স্ক্যান সম্পন্ন" else "Scan completed"
    "partial"->if(bn)"রিপোর্ট সংরক্ষিত · কিছু APK যাচাই বাকি" else "Report saved · partial APK coverage"
    "canceled"->if(bn)"স্ক্যান বাতিল" else "Scan canceled"
    "failed"->if(bn)"স্ক্যান অসম্পূর্ণ; আবার চেষ্টা করুন" else "Scan interrupted; retry"
    else->if(bn)"স্ক্যান প্রস্তুত" else "Ready to scan"
}
class ForegroundSecurityScan:Service(){
    companion object{private const val CHANNEL="smart_scan_progress_v1";private const val ID=7425}
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    private var job:Job?=null
    private var wake:PowerManager.WakeLock?=null
    private val manager get()=getSystemService(NotificationManager::class.java)
    override fun onBind(intent:Intent?)=null
    private fun notification(s:ScanSession):Notification{
        val bn=ExperiencePreferences.language(this)=="bn"
        val open=PendingIntent.getActivity(this,7425,Intent(this,MainActivity::class.java).putExtra("open_smart_scan",true)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val cancel=PendingIntent.getService(this,7426,Intent(this,ForegroundSecurityScan::class.java).setAction("scan.cancel"),PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val line=scanPhaseText(s.phase,bn)+(if(s.total>0)" · ${s.done}/${s.total}" else "")
        return Notification.Builder(this,CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Amar Security · "+if(bn)"স্মার্ট স্ক্যান" else "Smart Scan")
            .setContentText(line).setContentIntent(open).setOngoing(s.running).setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE).setCategory(Notification.CATEGORY_PROGRESS)
            .setProgress(s.total,s.done,s.phase!="apps"||s.total==0)
            .addAction(Notification.Action.Builder(null,if(bn)"স্ক্যান বন্ধ" else "Stop scan",cancel).build()).build()
    }
    private fun publish(s:ScanSession){
        ForegroundScanState.update(s)
        runCatching{manager.notify(ID,notification(s))}
    }
    override fun onStartCommand(intent:Intent?,flags:Int,startId:Int):Int{
        if(intent?.action=="scan.cancel"){job?.cancel();if(job==null)stopSelf();return START_NOT_STICKY}
        if(intent?.action!="scan.start"){if(job==null)stopSelf();return START_NOT_STICKY}
        if(job!=null)return START_NOT_STICKY
        try{
            manager.createNotificationChannel(NotificationChannel(CHANNEL,"Smart Security scan progress",NotificationManager.IMPORTANCE_LOW))
            startForeground(ID,notification(ForegroundScanState.state.value))
            check(SimpleSchedule.markAttempt(this))
            wake=getSystemService(PowerManager::class.java)?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,"AmarSecurity:smartScan")?.apply{setReferenceCounted(false);acquire(10*60*1000L)}
            job=scope.launch(start=CoroutineStart.LAZY){
                var final=ScanSession(phase="failed")
                try{
                    val result=withTimeout(10*60*1000L){
                        val apps=withContext(Dispatchers.IO){val work=kotlin.coroutines.coroutineContext;inventory(applicationContext){work.ensureActive()}}
                        check(apps.isNotEmpty())
                        publish(ForegroundScanState.state.value.copy(running=true,done=0,total=apps.size,phase="apps"))
                        val ready=withContext(Dispatchers.IO){ShizukuSetup.state(applicationContext)==ShizukuState.READY}
                        scanSimple(applicationContext,apps,ready,onPhase={phase->
                            withContext(Dispatchers.Main.immediate){publish(ForegroundScanState.state.value.copy(phase=phase))}
                        }){done->
                            withContext(Dispatchers.Main.immediate){publish(ForegroundScanState.state.value.copy(done=done))}
                        }
                    }
                    val saved=withContext(Dispatchers.IO){SimpleSchedule.finish(applicationContext,result)}
                    final=ForegroundScanState.state.value.copy(running=false,phase=if(!saved)"failed" else if(result.fullyCovered)"complete" else "partial",result=if(saved)result else ForegroundScanState.state.value.result)
                }catch(_:TimeoutCancellationException){final=ForegroundScanState.state.value.copy(running=false,phase="failed")}
                catch(e:CancellationException){final=ForegroundScanState.state.value.copy(running=false,phase="canceled");throw e}
                catch(_:Exception){final=ForegroundScanState.state.value.copy(running=false,phase="failed")}
                finally{
                    ForegroundScanState.update(final)
                    FullScanGate.release("manual")
                    runCatching{wake?.let{if(it.isHeld)it.release()}};wake=null;job=null
                    stopForeground(STOP_FOREGROUND_REMOVE);stopSelf()
                }
            }
            job?.start()
        }catch(_:Exception){
            FullScanGate.release("manual")
            ForegroundScanState.update(ForegroundScanState.state.value.copy(running=false,phase="failed"))
            runCatching{wake?.let{if(it.isHeld)it.release()}};wake=null
            stopForeground(STOP_FOREGROUND_REMOVE);stopSelf()
        }
        return START_NOT_STICKY
    }
    override fun onTaskRemoved(rootIntent:Intent?){super.onTaskRemoved(rootIntent)}
    override fun onDestroy(){scope.cancel();runCatching{wake?.let{if(it.isHeld)it.release()}};wake=null;super.onDestroy()}
}
