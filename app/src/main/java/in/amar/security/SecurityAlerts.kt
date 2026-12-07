package `in`.amar.security

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.security.MessageDigest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class SecurityAlert(val id:String,val key:String,val label:String,val detail:String,val category:String,
    val pkg:String?,val uid:Int,val signer:String?,val updated:Long,val time:Long,val danger:Boolean)

internal object SecurityAlerts {
    private const val HIGH="security_threats_v2"
    private const val REVIEW="security_reviews_v2"
    private const val SPOTLIGHT="critical_threat_spotlight_v1"
    private const val ARCHIVE="critical_threat_history_v1"
    private const val LIMIT=64
    private const val DAY=86_400_000L
    private val changes=MutableStateFlow(0L)
    val revision=changes.asStateFlow()
    private fun prefs(c:Context)=c.getSharedPreferences("security_alerts_v2",Context.MODE_PRIVATE)
    private fun clean(s:String,max:Int)=s.filterNot(Char::isISOControl).take(max)
    private fun id(f:SimpleFinding):String {
        val a=f.app
        val raw=listOf(f.key,a?.packageName,a?.uid,a?.signatureSha256,a?.lastUpdated).joinToString("|")
        return MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)).joinToString(""){"%02x".format(it.toInt() and 255)}
    }
    fun danger(key:String)=key.endsWith(":offline-ioc")||key.endsWith(":yara-ioc")||key=="vpn:country-mismatch"||key.startsWith("network:indicator:")
    private fun decode(raw:String):SecurityAlert?=runCatching{
        val j=JSONObject(raw)
        SecurityAlert(j.getString("id"),j.getString("key"),j.getString("label"),j.getString("detail"),j.getString("category"),
            j.optString("pkg").takeIf{it.isNotEmpty()},j.optInt("uid",-1),j.optString("signer").takeIf{it.isNotEmpty()},
            j.optLong("updated"),j.getLong("time"),j.getBoolean("danger"))
    }.getOrNull()
    @Synchronized fun records(c:Context):List<SecurityAlert> = prefs(c).all.values.mapNotNull{(it as? String)?.let(::decode)}
        .filterNot{TrustedFindings.suppresses(c,it)}.sortedByDescending{it.time}.take(LIMIT)
    @Synchronized fun report(c:Context,f:SimpleFinding) {
        runCatching {
            if(TrustedFindings.suppresses(c,f))return
            val id=id(f)
            val p=prefs(c)
            val old=p.getString(id,null)?.let(::decode)
            val now=System.currentTimeMillis()
            // Deduplicate persistent observations rather than alarming on every scan.
            if(old!=null&&now-old.time in 0 until DAY)return
            val a=f.app
            val r=SecurityAlert(id,clean(f.key,300),clean(f.label,120),clean(f.detail,1200),clean(f.category,80),
                a?.packageName,a?.uid?:-1,a?.signatureSha256,a?.lastUpdated?:0,now,danger(f.key))
            val j=JSONObject().put("id",r.id).put("key",r.key).put("label",r.label).put("detail",r.detail)
                .put("category",r.category).put("pkg",r.pkg.orEmpty()).put("uid",r.uid).put("signer",r.signer.orEmpty())
                .put("updated",r.updated).put("time",r.time).put("danger",r.danger)
            val e=p.edit().putString(id,j.toString())
            val others=p.all.entries.mapNotNull{(storedId,value)->(value as? String)?.let(::decode)?.takeIf{it.id==storedId&&storedId!=id}}.sortedByDescending{it.time}
            others.drop(LIMIT-1).forEach{e.remove(it.id)}
            if(!e.commit())return
            changes.value=changes.value+1
            notify(c,r)
        }
    }
    @Synchronized fun clearTrusted(c:Context){
        val p=prefs(c)
        val nm=c.getSystemService(NotificationManager::class.java)
        val matching=p.all.entries.mapNotNull{(k,v)->(v as? String)?.let(::decode)?.takeIf{it.id==k&&TrustedFindings.suppresses(c,it)}}
        val e=p.edit()
        matching.forEach{r->e.remove(r.id);runCatching{nm?.cancel(r.id,7428);nm?.cancel(r.id,7429)}}
        if(matching.isNotEmpty()&&e.commit())changes.value=changes.value+1
        SimpleSchedule.cancelSummary(c)
    }
    private fun notify(c:Context,r:SecurityAlert){
        if(TrustedFindings.suppresses(c,r))return
        val nm=c.getSystemService(NotificationManager::class.java)?:return
        nm.createNotificationChannel(NotificationChannel(HIGH,"Threat detected",NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(REVIEW,"Security review alerts",NotificationManager.IMPORTANCE_DEFAULT))
        if(!nm.areNotificationsEnabled()||(Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED))return
        val bn=ExperiencePreferences.language(c)=="bn"
        val spotlight=r.danger&&CriticalAlertPreferences.enabled(c)&&CriticalAlertPreferences.eligible(r.key)
        if(spotlight){
            nm.createNotificationChannel(NotificationChannel(SPOTLIGHT,"Critical threat spotlight",NotificationManager.IMPORTANCE_HIGH))
            nm.createNotificationChannel(NotificationChannel(ARCHIVE,"Critical threat details",NotificationManager.IMPORTANCE_DEFAULT).apply{setSound(null,null);enableVibration(false)})
        }
        val channel=if(spotlight)ARCHIVE else if(r.danger)HIGH else REVIEW
        val open=Intent(c,MainActivity::class.java).setData(android.net.Uri.parse("amar-security://alert/"+r.id))
            .putExtra("security_alert_id",r.id).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val tap=PendingIntent.getActivity(c,0,open,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val title=if(r.category==SystemThreatPolicy.SYSTEM_MATCH){if(bn)"⚠ সিস্টেম অ্যাপে থ্রেটের প্রমাণ" else "⚠ System app threat evidence"}else if(r.danger){if(bn)"⚠ থ্রেট শনাক্ত — যাচাই করুন" else "⚠ Threat detected — review now"}else{if(bn)"সিকিউরিটি সতর্কতা" else "Security review alert"}
        val public=Notification.Builder(c,channel).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Amar Security").setContentText(if(bn)"সিকিউরিটি সতর্কতা" else "Security alert").build()
        val n=Notification.Builder(c,channel).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setColor(if(r.danger)0xffb91c1c.toInt() else 0xffa16207.toInt())
            .setContentTitle(title).setContentText(r.label+" · "+r.category)
            .setStyle(Notification.BigTextStyle().bigText(r.label+"\n"+r.detail))
            .setCategory(Notification.CATEGORY_ERROR).setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(public).setContentIntent(tap).setAutoCancel(true)
            .addAction(Notification.Action.Builder(null,if(bn)"বিস্তারিত / অ্যাকশন" else "Review & act",tap).build()).build()
        nm.notify(r.id,7428,n)
        if(spotlight){
            val temporary=Notification.Builder(c,SPOTLIGHT).setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(title).setContentText(r.label.take(100)).setColor(0xffb91c1c.toInt())
                .setCategory(Notification.CATEGORY_ERROR).setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(public)
                .setContentIntent(tap).setAutoCancel(true).setTimeoutAfter(10000L).setOnlyAlertOnce(true).build()
            nm.notify(r.id,7429,temporary)
        }
    }
}
