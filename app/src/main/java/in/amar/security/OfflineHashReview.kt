package `in`.amar.security

import android.content.Context
import android.os.SystemClock
import java.io.File
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

internal data class OfflineHit(val app:AppEntry,val sources:Int,val complete:Boolean)
internal data class OfflineHashReview(val hits:List<OfflineHit>,val complete:Int,val attempted:Int,val total:Int,val count:Int)
private data class Stamp(val path:String,val size:Long,val modified:Long)
private data class Identity(val pkg:String,val uid:Int,val signer:String,val updated:Long)
private data class Cached(val stamps:List<Stamp>,val hashes:List<String>,val expires:Long)
private val recent=object:LinkedHashMap<Identity,Cached>(512,.75f,true){
    override fun removeEldestEntry(eldest:MutableMap.MutableEntry<Identity,Cached>?):Boolean=size>1024
}
private const val APK_LIMIT=536870912L
private const val FULL_BUDGET=4L*1024*1024*1024
private var nextStart=0
private fun stamps(paths:List<String>)=paths.map{val f=File(it);Stamp(it,f.length(),f.lastModified())}
internal fun offlineMatchBits(hashes:Iterable<String>,db:Map<String,Int>):Int=hashes.fold(0){acc,h->acc or (db[h]?:0)}
internal fun offlineSourceNames(bits:Int)=listOf("ESET Research","Amnesty Security Lab","Echap").filterIndexed{i,_->bits and (1 shl i)!=0}.joinToString(", ")
/** Serialized by Smart Scan; immutable database snapshot, no network calls. */
internal suspend fun scanOfflineHashes(c:Context,apps:List<AppEntry>):OfflineHashReview{
    val db=OfflineIocDatabase.snapshot(c)
    val hits=mutableListOf<OfflineHit>()
    var left=if(apps.size==1)APK_LIMIT else FULL_BUDGET;var complete=0;var attempted=0
    val deadline=SystemClock.elapsedRealtime()+(if(apps.size==1)90000L else 120000L)
    val sorted=apps.sortedByDescending{it.lastUpdated}
    val start=if(sorted.isEmpty())0 else nextStart.mod(sorted.size)
    var advance=0
    for((index,a) in (sorted.drop(start)+sorted.take(start)).withIndex()){
        kotlin.coroutines.coroutineContext.ensureActive()
        val signer=a.signatureSha256?:continue
        val key=Identity(a.packageName,a.uid,signer,a.lastUpdated)
        val paths=verifiedApkPaths(c,a)?:continue
        val before=stamps(paths)
        if(before.any{it.size !in 1..APK_LIMIT||it.modified<=0})continue
        val cached=recent[key]?.takeIf{it.expires>=SystemClock.elapsedRealtime()&&it.stamps==before}?.hashes
        val hashes=ArrayList<String>(paths.size)
        val finished:Boolean
        if(cached!=null){hashes.addAll(cached);finished=true}else{
            val remaining=deadline-SystemClock.elapsedRealtime()
            val size=before.sumOf{it.size}
            if(remaining<=0||size>left)continue
            attempted++;left-=size;advance=index+1
            finished=withTimeoutOrNull(minOf(remaining,if(apps.size==1)90000L else 30000L)){
                for(p in paths)hashApkFile(p)?.let{hashes.add(it)}
                hashes.size==paths.size
            }==true
        }
        // Preserve positive evidence from readable APKs even if another split
        // fails; cache only complete, identity-verified reviews.
        if(verifiedApkPaths(c,a)!=paths||stamps(paths)!=before)continue
        if(finished){
            if(cached==null)recent[key]=Cached(before,hashes.toList(),SystemClock.elapsedRealtime()+1800000L)
            complete++
        }
        val bits=offlineMatchBits(hashes,db.hashes)
        if(bits!=0){
            hits.add(OfflineHit(a,bits,finished))
            SecurityAlerts.report(c,SimpleFinding(a.packageName+":offline-ioc",a.label,"Exact APK SHA-256 research indicator: "+offlineSourceNames(bits)+". Review the evidence; not proof of abuse.",a,SystemThreatPolicy.malwareCategory(a),1000.0))
        }
    }
    if(sorted.isNotEmpty())nextStart=(start+maxOf(1,advance)).mod(sorted.size)
    return OfflineHashReview(hits,complete,attempted,apps.size,db.hashes.size)
}
