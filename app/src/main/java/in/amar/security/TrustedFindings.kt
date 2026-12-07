package `in`.amar.security

import android.content.Context
import java.security.MessageDigest
import org.json.JSONObject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class TrustIdentity(val pkg:String,val uid:Int,val signer:String,val updated:Long){
    companion object{
        fun of(a:AppEntry):TrustIdentity?{
            val signer=a.signatureSha256?:return null
            return TrustIdentity(a.packageName,a.uid,signer,a.lastUpdated).takeIf{it.valid()}
        }
    }
    fun valid()=pkg.isNotBlank()&&uid>=0&&signer.matches(Regex("[a-fA-F0-9]{64}"))&&updated>0
}
internal data class TrustedFinding(val id:String,val identity:TrustIdentity,val key:String,val label:String,val detail:String,val category:String,val marked:Long)
internal object TrustedFindings{
    private const val LIMIT=256
    private val changes=MutableStateFlow(0L)
    val revision=changes.asStateFlow()
    private fun prefs(c:Context)=c.getSharedPreferences("user_trusted_findings_v1",Context.MODE_PRIVATE)
    // Keep changing activity counters out of an acknowledgement, but distinguish
    // changed privacy/SDK evidence and newly matched hash research sources.
    internal fun evidence(key:String,detail:String):String=when{
        key.endsWith(":offline-ioc")->detail.substringBefore(". ")
        key.endsWith(":privacy")||key.endsWith(":sdk")->detail
        else->key
    }
    internal fun id(identity:TrustIdentity,key:String,detail:String):String{
        val raw=listOf(identity.pkg,identity.uid.toString(),identity.signer.lowercase(java.util.Locale.ROOT),identity.updated.toString(),key,evidence(key,detail)).joinToString("\u0000")
        return MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8)).joinToString(""){"%02x".format(it.toInt() and 255)}
    }
    private fun decode(value:String):TrustedFinding?=runCatching{
        val j=JSONObject(value)
        val i=TrustIdentity(j.getString("pkg"),j.getInt("uid"),j.getString("signer"),j.getLong("updated"))
        check(i.valid())
        TrustedFinding(j.getString("id"),i,j.getString("key"),j.getString("label"),j.getString("detail"),j.getString("category"),j.getLong("marked"))
    }.getOrNull()
    fun records(c:Context):List<TrustedFinding> = prefs(c).all.entries.mapNotNull{(k,v)->(v as? String)?.let(::decode)?.takeIf{it.id==k}}.sortedByDescending{it.marked}.take(LIMIT)
    fun suppresses(c:Context,f:SimpleFinding):Boolean{
        if(!SystemThreatPolicy.canAcknowledge(f))return false
        val identity=f.app?.let{TrustIdentity.of(it)}?:return false
        return suppresses(c,identity,f.key,f.detail)
    }
    fun suppresses(c:Context,r:SecurityAlert):Boolean{
        if(r.category==SystemThreatPolicy.SYSTEM_MATCH)return false
        val i=TrustIdentity(r.pkg?:return false,r.uid,r.signer?:return false,r.updated)
        return i.valid()&&suppresses(c,i,r.key,r.detail)
    }
    private fun suppresses(c:Context,i:TrustIdentity,key:String,detail:String):Boolean{
        val token=id(i,key,detail)
        return prefs(c).getString(token,null)?.let(::decode)?.let{it.id==token&&it.identity==i&&it.key==key}==true
    }
    // Caller must re-check the current installed app identity before marking.
    @Synchronized fun mark(c:Context,f:SimpleFinding):Boolean{
        if(!SystemThreatPolicy.canAcknowledge(f))return false
        val i=f.app?.let{TrustIdentity.of(it)}?:return false
        val token=id(i,f.key,f.detail)
        val p=prefs(c)
        if(!p.contains(token)&&p.all.size>=LIMIT)return false
        val j=JSONObject().put("id",token).put("pkg",i.pkg).put("uid",i.uid).put("signer",i.signer)
            .put("updated",i.updated).put("key",f.key).put("label",f.label.take(120)).put("detail",f.detail.take(1200))
            .put("category",f.category).put("marked",System.currentTimeMillis())
        if(!p.edit().putString(token,j.toString()).commit())return false
        changes.value=changes.value+1
        return true
    }
    @Synchronized fun restore(c:Context,id:String):Boolean{
        if(!prefs(c).edit().remove(id).commit())return false
        changes.value=changes.value+1
        return true
    }
}
