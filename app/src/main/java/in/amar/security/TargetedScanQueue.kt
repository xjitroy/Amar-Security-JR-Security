package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import org.json.JSONObject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class TargetedStatus(val pending:Int=0,val lastPackage:String="",val lastTime:Long=0,val coverage:String="")
internal object TargetedScanQueue{
    private const val LIMIT=256
    private const val COOLDOWN=6*60*60*1000L
    private val mutable=MutableStateFlow(TargetedStatus())
    val state=mutable.asStateFlow()
    private fun prefs(c:Context)=c.getSharedPreferences("targeted-scan-v2",Context.MODE_PRIVATE)
    private fun valid(pkg:String)=pkg.length in 1..255&&pkg.matches(Regex("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)*"))
    private fun pending(c:Context)=prefs(c).getStringSet("pending",emptySet()).orEmpty().filter{valid(it.substringBefore('|'))&&it.substringAfter('|').toLongOrNull()!=null}.take(LIMIT).toMutableSet()
    @Suppress("DEPRECATION")
    @Synchronized fun enqueue(c:Context,pkg:String,install:Boolean):Boolean{
        if(!valid(pkg)||pkg==c.packageName)return false
        val update=runCatching{c.packageManager.getPackageInfo(pkg,0).lastUpdateTime}.getOrNull()?:return false
        val p=prefs(c);val key="$pkg|$update";val rows=pending(c)
        if(key in rows)return true
        val now=System.currentTimeMillis()
        val last=p.getLong("done:$key",0)
        if(last>0&&(install||now-last in 0 until COOLDOWN))return false
        rows.removeAll{it.substringBefore('|')==pkg}
        if(rows.size>=LIMIT)return false
        if(!p.edit().putStringSet("pending",rows).commit())return false
        mutable.value=mutable.value.copy(pending=rows.size)
        return true
    }
    @Suppress("DEPRECATION")
    @Synchronized fun reconcile(c:Context){
        val p=prefs(c)
        val current=runCatching{c.packageManager.getInstalledPackages(0).filter{it.packageName!=c.packageName}.associate{it.packageName to it.lastUpdateTime}}.getOrNull()?:return
        if(current.size>8192)return
        val old=runCatching{JSONObject(p.getString("known","{}")?:"{}")}.getOrDefault(JSONObject())
        val first=!p.contains("known")
        val known=JSONObject()
        for((pkg,version) in current){
            if(first||old.optLong(pkg,-1)==version||p.getLong("done:$pkg|$version",0)>0||enqueue(c,pkg,true))known.put(pkg,version)
            else if(old.has(pkg))known.put(pkg,old.optLong(pkg,-1))
        }
        val editor=p.edit().putString("known",known.toString())
        // Remove obsolete per-version cooldowns; cap persistent history to current identities.
        p.all.keys.filter{it.startsWith("done:")||it.startsWith("retry:")}.forEach{k->
            val value=k.substringAfter(':');if(current[value.substringBefore('|')]?.toString()!=value.substringAfter('|'))editor.remove(k)
        }
        editor.commit()
        mutable.value=mutable.value.copy(pending=pending(c).size)
    }
    @Synchronized fun next(c:Context)=pending(c).sortedWith(compareBy<String>{prefs(c).getLong("retry:$it",0)}.thenBy{it}).firstOrNull()
    @Synchronized fun hasPending(c:Context)=pending(c).isNotEmpty()
    @Synchronized fun retryPartial(c:Context,key:String,coverage:String):Boolean{
        val p=prefs(c);val count=p.getLong("retry:$key",0)
        if(key !in pending(c)||count>=2)return false
        if(!p.edit().putLong("retry:$key",count+1).commit())return false
        mutable.value=TargetedStatus(pending(c).size,key.substringBefore('|'),System.currentTimeMillis(),coverage.take(300)+" · retry queued")
        return true
    }
    @Synchronized fun finish(c:Context,key:String,coverage:String){
        val rows=pending(c);rows.remove(key)
        val now=System.currentTimeMillis()
        prefs(c).edit().putStringSet("pending",rows).putLong("done:$key",now).remove("retry:$key").commit()
        mutable.value=TargetedStatus(rows.size,key.substringBefore('|'),now,coverage.take(300))
    }
}
