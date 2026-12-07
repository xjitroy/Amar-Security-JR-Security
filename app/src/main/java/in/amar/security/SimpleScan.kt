package `in`.amar.security

import android.app.KeyguardManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.io.File
import java.security.MessageDigest
import java.time.LocalDate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class SimpleFinding(val key:String,val label:String,val detail:String,val app:AppEntry?=null,val category:String="Security",val weight:Double=0.0)
internal data class SimpleScanResult(val score:Int?,val checked:Int,val findings:List<SimpleFinding>,val limits:List<String>,val hashComplete:Int=0,val patternComplete:Int=0,val total:Int=0){
    val fullyCovered:Boolean get()=total>0&&checked==total&&hashComplete==total&&patternComplete==total
}

internal fun localReviewScore(checks:List<Boolean?>,appReviews:Int):Int?{
    val known=checks.filterNotNull()
    if(known.isEmpty()||known.size!=checks.size)return null
    // An advisory score for observed checks only, not probability of being malware-free.
    return (100-known.count{!it}*15-appReviews.coerceIn(0,10)*4).coerceIn(1,100)
}
internal fun excessiveNotifications(count:Long,elapsed:Long):Boolean =
    elapsed>=3600000L&&count>=20&&count.toDouble()*3600000.0/elapsed>=20.0

internal suspend fun dataReview(c:Context,apps:List<AppEntry>,now:Long):Map<Int,Long>?{
    val manager=c.getSystemService(NetworkStatsManager::class.java) ?: return null
    val start=now-86400000L
    val allowed=apps.filter{it.uniqueUid&&currentUser(it.uid)&&it.lastUpdated<=start&&it.signatureSha256!=null}.map{it.uid}.toSet()
    return try{
        val totals=HashMap<Int,Long>()
        var buckets=0
        for(type in listOf(ConnectivityManager.TYPE_WIFI,ConnectivityManager.TYPE_MOBILE)){
            val stats=manager.querySummary(type,null,start,now) ?: return null
            try{
                val b=NetworkStats.Bucket()
                while(stats.hasNextBucket()){
                    kotlin.coroutines.coroutineContext.ensureActive()
                    if(++buckets>100000||!stats.getNextBucket(b))return null
                    if(b.uid !in allowed||b.state!=NetworkStats.Bucket.STATE_DEFAULT)continue
                    if(b.rxBytes<0||b.txBytes<0)return null
                    totals[b.uid]=Math.addExact(totals[b.uid]?:0,Math.addExact(b.rxBytes,b.txBytes))
                }
            }finally{stats.close()}
        }
        totals
    }catch(e:CancellationException){throw e}catch(_:Exception){null}
}

private val scanMutex=kotlinx.coroutines.sync.Mutex()
internal suspend fun scanSimple(c:Context,apps:List<AppEntry>,ready:Boolean,targeted:Boolean=false,onPhase:suspend (String)->Unit={},onProgress:suspend (Int)->Unit):SimpleScanResult{
    scanMutex.lock()
    try{return scanSimpleUnlocked(c,apps,ready,targeted,onPhase,onProgress)}finally{scanMutex.unlock()}
}
@Suppress("DEPRECATION")
private suspend fun scanSimpleUnlocked(c:Context,apps:List<AppEntry>,ready:Boolean,targeted:Boolean=false,onPhase:suspend (String)->Unit={},onProgress:suspend (Int)->Unit):SimpleScanResult=withContext(Dispatchers.IO){
    val now=System.currentTimeMillis()
    val findings=mutableListOf<SimpleFinding>()
    val limits=mutableListOf<String>()
    val checks=mutableListOf<Boolean?>()
    var reviewed=0
    var reviewedRisk=0
    fun add(key:String,label:String,detail:String,app:AppEntry?=null,category:String="Security",weight:Double=0.0){
        val f=SimpleFinding(key,label,detail,app,category,weight)
        if(TrustedFindings.suppresses(c,f))return
        findings.add(f)
        SecurityAlerts.report(c,f)
    }
    if(!targeted){
    val lock=runCatching{c.getSystemService(KeyguardManager::class.java)?.isDeviceSecure}.getOrNull()
    checks.add(lock)
    if(lock==false)add("lock","Screen lock missing","No secure PIN, password or pattern reported.")
    val patch=runCatching{LocalDate.parse(Build.VERSION.SECURITY_PATCH)}.getOrNull()
    val age=patch?.let{java.time.temporal.ChronoUnit.DAYS.between(it,LocalDate.now())}?.takeIf{it>=0}
    checks.add(age?.let{it<=180})
    if(age!=null&&age>180)add("patch","Old security patch","Reported Android patch is $age days old.")
    if(lock==null||age==null)limits.add("Some device security evidence unavailable.")
    }
    fun components(key:String)=runCatching{
        Settings.Secure.getString(c.contentResolver,key).orEmpty().split(':').filter{it.isNotBlank()}
            .mapNotNull{android.content.ComponentName.unflattenFromString(it)?.packageName}.toSet()
    }.getOrNull()
    val access=components("enabled_accessibility_services")
    val listeners=components("enabled_notification_listeners")
    val adminComponents=runCatching{c.getSystemService(android.app.admin.DevicePolicyManager::class.java)?.let{it.activeAdmins.orEmpty()}}.getOrNull()
    val admins=adminComponents?.map{it.packageName}?.toSet()
    val notification=NotificationEvidence.snapshot()
    val elapsed=notification.beganAt?.let{now-it}?:0
    if(!notification.active||elapsed<3600000L)limits.add("Notification rate requires permission and at least one hour of observations.")
    val usage=readUsageEvidence(c)
    val serviceTimes=if(!targeted&&usage.accessGranted)readServiceActivity(c,apps,now)else null
    if(serviceTimes==null)limits.add("Service activity unavailable; grant Usage Access.")
    else limits.add("Activity: completed observed foreground-service sessions in the requested 24 hours; open/missing sessions are not counted. Not total background uptime.")
    val data=if(!targeted&&usage.accessGranted)dataReview(c,apps,now)else null
    if(data==null)limits.add("Background data history unavailable or incomplete; grant Usage Access.")
    else limits.add("Data: reported OS default-state UID totals, past 24 hours; not live connections.")
    val pm=c.packageManager
    onPhase("apps")
    for((index,a) in apps.withIndex()){
        kotlin.coroutines.coroutineContext.ensureActive()
        val valid=runCatching{
            val p=pm.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
            a.signatureSha256!=null&&p.applicationInfo?.uid==a.uid&&p.lastUpdateTime==a.lastUpdated&&signingDigest(p)==a.signatureSha256
        }.getOrDefault(false)
        if(valid){
            reviewed++
            val core=SystemThreatPolicy.core(c,a)
            val activeAdmin=admins?.contains(a.packageName)==true
            val expectedAdmin=activeAdmin&&SystemThreatPolicy.expectedAdmin(c,a,adminComponents.orEmpty())
            // OS-integrated roles are not malware evidence. User admin remains reviewable.
            val risk=if(!core&&access!=null&&listeners!=null&&admins!=null)NativeCore.reviewPrivacy(SystemThreatPolicy.reviewGrants(a.granted.toList(),expectedAdmin),a.packageName in access,activeAdmin&&!expectedAdmin,a.packageName in listeners)else null
            if(!a.system&&activeAdmin&&!expectedAdmin)add(a.packageName+":device-admin",a.label,"Active Device Admin: may restrict removal or permission changes. Review the app and its purpose; admin access alone is not malware.",a,SystemThreatPolicy.ADMIN_REVIEW)
            if(!risk.isNullOrBlank()){
                reviewedRisk++
                add(a.packageName+":privacy",a.label,risk,a)
            }
            if(!a.system&&a.targetSdk in 1..28){
                reviewedRisk++
                add(a.packageName+":sdk",a.label,"Targets an older Android API (${a.targetSdk}); review updates.",a)
            }
            val n=notification.counts[a.packageName]?.takeIf{notification.active&&notification.beganAt?.let{it>=a.lastUpdated}==true}
            val bytes=data?.get(a.uid)?.takeIf{a.uniqueUid&&a.lastUpdated<=now-86400000L}
            val service=serviceTimes?.get(a.packageName)
            val flags=NativeCore.observedBehavior(service,bytes,n,elapsed)?:0
            if(!core&&flags and 8!=0&&service!=null&&bytes!=null)
                add(a.packageName+":combined",a.label,"Combined review: "+formatUsage(service)+" completed foreground-service activity and "+android.text.format.Formatter.formatFileSize(c,bytes)+" OS background-state data in the requested 24 hours. May be legitimate; inspect expected purpose.",a,"Suspicious activity",service.toDouble())
            if(!core&&flags and 1!=0&&service!=null)
                add(a.packageName+":service",a.label,"Long foreground-service activity: "+formatUsage(service)+" completed observed sessions (24 h). Not total background time.",a,"Background activity",service.toDouble())
            if(!core&&flags and 2!=0&&bytes!=null)
                add(a.packageName+":data",a.label,"High background-state data: "+android.text.format.Formatter.formatFileSize(c,bytes)+" (requested 24 h).",a,"Background data",bytes.toDouble())
            if(!core&&flags and 4!=0&&n!=null)
                add(a.packageName+":notify",a.label,"High notification rate: $n posted events in ${elapsed/60000} observed minutes. Updates may count.",a,"Notifications",n.toDouble()*3600000/elapsed)
        }
        onProgress(index+1)
    }
    onPhase("hash")
    val offline=scanOfflineHashes(c,apps)
    for(hit in offline.hits){
        reviewedRisk++
        add(hit.app.packageName+":offline-ioc",hit.app.label,"Exact APK SHA-256 research indicator: "+offlineSourceNames(hit.sources)+". "+(if(hit.complete)"All admitted APK files hashed. " else "Partial APK coverage; positive evidence retained. ")+"Review source evidence; not proof of abuse.",hit.app,SystemThreatPolicy.malwareCategory(hit.app),1000.0)
    }
    if(!targeted)limits.add("Full scan uses bounded 4 GiB aggregate read budgets per hash/pattern phase and bounded time. Skipped apps remain unknown, not safe.")
    limits.add("Offline SHA-256: ${offline.complete}/${offline.total} visible apps checked, ${offline.count} unique indicators. Partial scans and nonmatches are not clean verdicts.")
    onPhase("pattern")
    val pattern=scanLocalPatterns(c,apps)
    for(a in pattern.hits){
        reviewedRisk++
        add(a.packageName+":yara-ioc",a.label,"Local YARA-X pattern matched Amnesty Security Lab NoviSpy research. Investigate; pattern match alone is not proof of infection.",a,SystemThreatPolicy.malwareCategory(a),900.0)
    }
    limits.add("YARA-X: ${pattern.checked}/${pattern.total} visible apps reviewed with two curated NoviSpy DEX rules. Unreadable, skipped or unsupported APKs remain unknown."+if(pattern.unavailable)" Isolated engine unavailable." else "")
    if(ready&&!targeted){
        onPhase("battery")
        // One service binding. Bound expensive charged-period dumps; never pretend unmeasured apps are clean.
        val candidates=apps.filter{it.uniqueUid&&it.signatureSha256!=null&&it.uid in 10000..99999&&!SystemThreatPolicy.core(c,it)}
        val selected=candidates.sortedWith(compareByDescending<AppEntry>{serviceTimes?.get(it.packageName)?:0L}.thenByDescending{data?.get(it.uid)?:0L}).take(20)
        var measured=0
        withBackgroundService(c){svc->
            for(a in selected){
                kotlin.coroutines.coroutineContext.ensureActive()
                val raw=svc.readBatteryEvidence(a.packageName,a.uid,a.signatureSha256!!,a.lastUpdated)
                val result=runCatching{JSONObject(raw ?: error("No evidence"))}.getOrNull()
                val start=result?.optLong("observation_start_ms",-1)?:-1
                val mah=result?.optDouble("estimated_mah",Double.NaN)?:Double.NaN
                if(start in a.lastUpdated..now&&mah.isFinite()&&mah>=0){
                    measured++
                    val rate=NativeCore.observedBatteryRate(mah,now-start)
                    if(rate!=null&&mah>=100.0&&rate>=25.0)add(a.packageName+":battery",a.label,"High OS UID energy estimate: ${"%.1f".format(mah)} mAh · ${"%.1f".format(rate)} mAh/h since "+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(start))+". Total estimate, not background-only.",a,"Battery drain",rate)
                }
            }
        }
        limits.add("Battery estimate: $measured/${candidates.size} eligible apps measured (max 20 prioritized per scan).")
    }else limits.add("Battery attribution needs an authorized foreground Shizuku scan.")
    if(reviewed!=apps.size)limits.add("Verified current identity for $reviewed/${apps.size} visible apps.")
    if(access==null||listeners==null||admins==null)limits.add("Some active role evidence unavailable.")
    limits.add("Score uses local lock, security patch and observed app review indicators, including user-acknowledged evidence. Marking a finding does not change the measured security score or certify safety.")
    if(findings.size>250)limits.add("Finding display capped at 250, sorted within categories.")
    limits.add("Native core system apps are not flagged for expected permission/activity heuristics. Actual APK hash and curated pattern evidence remains reviewable. System status is not a clean verdict.")
    limits.add("No complete live endpoint or comprehensive malware detection yet. Server country alone is not a threat verdict.")
    limits.add("VirusTotal in-app existing-report batch review requires authorized API access and consent; no APK upload or bundled key.")
    SimpleScanResult(if(targeted)null else localReviewScore(checks,reviewedRisk),reviewed,findings.sortedWith(compareBy<SimpleFinding>{when(it.category){SystemThreatPolicy.SYSTEM_MATCH->0;"Security"->0;SystemThreatPolicy.ADMIN_REVIEW->1;"Suspicious activity"->1;"Background activity"->2;"Battery drain"->3;"Background data"->4;else->5}}.thenByDescending{it.weight}).take(250),limits,offline.complete,pattern.checked,apps.size)
}

/** The user's explicit report tap sends only the calculated base-APK hash, not a file. */
@Suppress("DEPRECATION")
internal suspend fun installedApkHash(c:Context,a:AppEntry):String?=withContext(Dispatchers.IO){
        try{
            val pm=c.packageManager
            fun info()=pm.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
            fun matches(p:android.content.pm.PackageInfo)=a.signatureSha256!=null&&p.applicationInfo?.uid==a.uid&&p.lastUpdateTime==a.lastUpdated&&signingDigest(p)==a.signatureSha256
            val p=info();check(matches(p))
            val f=File(p.applicationInfo?.sourceDir ?: error("No APK"))
            check(f.length() in 1..536870912L)
            val digest=MessageDigest.getInstance("SHA-256")
            f.inputStream().use{input->
                val bytes=ByteArray(65536);var total=0L
                while(true){
                    kotlin.coroutines.coroutineContext.ensureActive()
                    val n=input.read(bytes);if(n<0)break;total+=n;check(total<=536870912L);digest.update(bytes,0,n)
                }
            }
            check(matches(info()))
            digest.digest().joinToString(""){"%02x".format(it.toInt() and 255)}
        }catch(e:CancellationException){throw e}catch(_:Exception){null}
    }
internal suspend fun openVirusTotalReport(c:Context,a:AppEntry){
    val hash=installedApkHash(c,a)
    if(hash!=null)runCatching{c.startActivity(Intent(Intent.ACTION_VIEW,Uri.parse("https://www.virustotal.com/gui/file/"+hash)))}
    else android.widget.Toast.makeText(c,"APK hash unavailable",android.widget.Toast.LENGTH_SHORT).show()
}
