package `in`.amar.security

import android.content.*
import android.os.*
import java.io.File
import kotlinx.coroutines.*

internal data class PatternReview(val hits:List<AppEntry>,val checked:Int,val total:Int,val unavailable:Boolean)
private const val PATTERN_BUDGET=512L*1024*1024
private const val PATTERN_FULL_BUDGET=4L*1024*1024*1024
private const val PATTERN_WINDOW=180000L
private var patternStart=0
private class PatternConnection:ServiceConnection{
    val ready=CompletableDeferred<Messenger?>()
    override fun onServiceConnected(name:ComponentName?,service:IBinder?){ready.complete(service?.let{Messenger(it)})}
    override fun onServiceDisconnected(name:ComponentName?){ready.complete(null)}
    override fun onNullBinding(name:ComponentName?){ready.complete(null)}
    override fun onBindingDied(name:ComponentName?){ready.complete(null)}
}
private suspend fun requestPattern(endpoint:Messenger,path:String,timeout:Long):Int{
    val answer=CompletableDeferred<Int>()
    val reply=Messenger(Handler(Looper.getMainLooper()){m->
        if(m.what==2&&m.arg2==1)answer.complete(m.arg1)
        true
    })
    return try{
        ParcelFileDescriptor.open(File(path),ParcelFileDescriptor.MODE_READ_ONLY).use{fd->
            val msg=Message.obtain(null,1,0,1)
            msg.replyTo=reply;msg.data=Bundle().apply{putParcelable("apk",fd)}
            endpoint.send(msg)
        }
        withTimeoutOrNull(timeout){answer.await()}?:-2
    }catch(e:CancellationException){throw e}catch(_:Exception){-2}
}
// Use the existing isolated, read-only descriptor protocol for explicitly
// selected APK snapshots. Serialize isolated pattern work with installed scans.
private val patternMutex=kotlinx.coroutines.sync.Mutex()
internal suspend fun scanDownloadedApk(c:Context,file:File):Int{
    patternMutex.lock()
    try{
        if(!file.isFile||file.length() !in 1..128L*1024*1024)return -1
        val connection=PatternConnection()
        val ctx=c.applicationContext
        val bound=withContext(Dispatchers.Main.immediate){runCatching{ctx.bindService(Intent(ctx,YaraScanService::class.java),connection,Context.BIND_AUTO_CREATE)}.getOrDefault(false)}
        if(!bound)return -2
        try{
            val endpoint=withTimeoutOrNull(6000L){connection.ready.await()}?:return -2
            return requestPattern(endpoint,file.absolutePath,30000L)
        }finally{withContext(NonCancellable+Dispatchers.Main.immediate){runCatching{ctx.unbindService(connection)}}}
    }finally{patternMutex.unlock()}
}
private data class PatternKey(val pkg:String,val uid:Int,val signer:String,val updated:Long,val stamps:List<String>)
private data class PatternCache(val result:Int,val expires:Long)
// Only serialized Smart Scan uses this process-local cache; rule version fixed in APK.
private val patternCache=object:LinkedHashMap<PatternKey,PatternCache>(512,.75f,true){
    override fun removeEldestEntry(eldest:MutableMap.MutableEntry<PatternKey,PatternCache>?):Boolean=size>1024
}
private fun stamps(paths:List<String>)=paths.map{val f=File(it);"$it|${f.length()}|${f.lastModified()}"}
internal suspend fun scanLocalPatterns(context:Context,apps:List<AppEntry>):PatternReview{
    patternMutex.lock()
    try{return scanLocalPatternsUnlocked(context,apps)}finally{patternMutex.unlock()}
}
private suspend fun scanLocalPatternsUnlocked(context:Context,apps:List<AppEntry>):PatternReview{
    val c=context.applicationContext;val connection=PatternConnection()
    val sorted=apps.sortedByDescending{it.lastUpdated}
    if(sorted.isEmpty())return PatternReview(emptyList(),0,0,false)
    val start=patternStart.mod(sorted.size)
    val candidates=sorted.drop(start)+sorted.take(start)
    var advance=0
    val bound=withContext(Dispatchers.Main.immediate){runCatching{c.bindService(Intent(c,YaraScanService::class.java),connection,Context.BIND_AUTO_CREATE)}.getOrDefault(false)}
    if(!bound)return PatternReview(emptyList(),0,candidates.size,true)
    try{
        val endpoint=withTimeoutOrNull(6000){connection.ready.await()}?:return PatternReview(emptyList(),0,candidates.size,true)
        val hits=mutableListOf<AppEntry>();var checked=0;var left=if(apps.size==1)PATTERN_BUDGET else PATTERN_FULL_BUDGET
        val deadline=SystemClock.elapsedRealtime()+(if(apps.size==1)90000L else PATTERN_WINDOW)
        for((index,a) in candidates.withIndex()){
            kotlin.coroutines.coroutineContext.ensureActive()
            val signer=a.signatureSha256?:continue
            val paths=verifiedApkPaths(c,a)?:continue
            val before=stamps(paths)
            val key=PatternKey(a.packageName,a.uid,signer,a.lastUpdated,before)
            var result=patternCache[key]?.takeIf{it.expires>=SystemClock.elapsedRealtime()}?.result
            if(result==null){
                val size=paths.sumOf{File(it).length()}
                if(size<=0||size>left||size>PATTERN_BUDGET||SystemClock.elapsedRealtime()>=deadline)continue
                left-=size;advance=index+1
                var scanned=false;var partial=false;var match=false;var sessionFailed=false
                val appDeadline=minOf(deadline,SystemClock.elapsedRealtime()+(if(apps.size==1)90000L else 45000L))
                for(path in paths){
                    val remaining=appDeadline-SystemClock.elapsedRealtime()
                    if(remaining<=0){partial=true;break}
                    when(requestPattern(endpoint,path,minOf(remaining,if(apps.size==1)30000L else 12000L))){
                        1->{match=true;break}
                        0->scanned=true
                        2->Unit // Valid resource-only split: not a code scan or failure.
                        -1->partial=true
                        else->{partial=true;sessionFailed=true}
                    }
                    // Only a transport timeout/death blocks further work in this session.
                    if(sessionFailed)break
                }
                result=if(match)1 else if(scanned&&!partial)0 else -1
                if(sessionFailed){
                    return PatternReview(hits,checked,candidates.size,true)
                }

            }
            if(verifiedApkPaths(c,a)!=paths||stamps(paths)!=before)continue
            if(result>=0){
                if(patternCache[key]?.result!=result||patternCache[key]?.expires?.let{it<SystemClock.elapsedRealtime()}!=false)patternCache[key]=PatternCache(result,SystemClock.elapsedRealtime()+1800000L)
                checked++;if(result==1){
                    hits.add(a)
                    SecurityAlerts.report(c,SimpleFinding(a.packageName+":yara-ioc",a.label,"Local YARA-X match: Amnesty Security Lab NoviSpy DEX pattern. Investigate; match is not proof of infection.",a,SystemThreatPolicy.malwareCategory(a),900.0))
                }
            }
        }
        return PatternReview(hits,checked,candidates.size,false)
    }finally{
        patternStart=(start+maxOf(1,advance)).mod(sorted.size)
        withContext(NonCancellable+Dispatchers.Main.immediate){runCatching{c.unbindService(connection)}}
    }
}
