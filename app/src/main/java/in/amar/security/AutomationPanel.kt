package `in`.amar.security

import android.content.Context
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal data class AdvisoryRule(val enabled:Boolean=false,val trigger:String="low_battery",val threshold:Int=15,
    val cooldown:Int=60,val last:Long?=null,val suggestion:String?=null){
    fun json()=JSONObject().put("enabled",enabled).put("trigger",trigger).put("threshold",threshold)
        .put("cooldown_minutes",cooldown).put("last_trigger_ms",last ?: JSONObject.NULL)
}
internal object AdvisoryAutomation{
    private val lock=Any()
    private val triggers=setOf("low_battery","thermal","night_screen_off","charging")
    private fun prefs(c:Context)=c.getSharedPreferences("advisory-rule-v1",Context.MODE_PRIVATE)
    fun read(c:Context):AdvisoryRule=synchronized(lock){
        val p=prefs(c)
        val last=p.getLong("last",0L).takeIf{it>0}
        AdvisoryRule(p.getBoolean("enabled",false),p.getString("trigger","low_battery") ?: "low_battery",
            p.getInt("threshold",15),p.getInt("cooldown",60),last,p.getString("suggestion",null))
    }
    fun save(c:Context,r:AdvisoryRule):Boolean=synchronized(lock){
        if(r.trigger !in triggers||r.threshold !in 5..40||r.cooldown !in setOf(30,60,120,240))return@synchronized false
        val old=read(c)
        val changed=old.trigger!=r.trigger||old.threshold!=r.threshold||old.cooldown!=r.cooldown
        val p=prefs(c).edit().putBoolean("enabled",r.enabled).putString("trigger",r.trigger).putInt("threshold",r.threshold).putInt("cooldown",r.cooldown)
        if(changed)p.remove("last").remove("suggestion")
        p.commit()
    }
    fun evaluate(c:Context,sample:JSONObject):String=synchronized(lock){
        val r=read(c)
        val raw=NativeCore.evaluateAutomation(r.json().toString(),sample.toString()) ?: return@synchronized "Rule evidence unavailable"
        val outcome=JSONObject(raw)
        val status=outcome.getString("status")
        if(status=="suggestion_ready"){
            if(!prefs(c).edit().putLong("last",sample.getLong("wall_ms")).putString("suggestion",outcome.getString("suggestion")).commit())
                return@synchronized "Suggestion state could not be saved"
        }
        status
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun AutomationPanel(){
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var saved by remember{mutableStateOf(AdvisoryRule())}
    var draft by remember{mutableStateOf(AdvisoryRule())}
    var busy by remember{mutableStateOf(true)}
    var result by remember{mutableStateOf("")}
    LaunchedEffect(Unit){
        try{saved=withContext(Dispatchers.IO){AdvisoryAutomation.read(context)};draft=saved}finally{busy=false}
    }
    fun action(work:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{work()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){result="Rule or sample evidence unavailable"}finally{busy=false}
        }
    }
    ElevatedCard(Modifier.fillMaxWidth()){
        Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(7.dp)){
            Text("Light automation rule",style=MaterialTheme.typography.titleMedium)
            Text("Optional local suggestion only. Evaluates on manual or scheduled battery samples; Android may delay scheduling. Never changes app permissions or system settings unattended.",style=MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
                Switch(checked=draft.enabled,onCheckedChange={draft=draft.copy(enabled=it)},enabled=!busy)
                Text(if(draft.enabled)"Advisory enabled" else "Advisory disabled")
            }
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                for((id,label) in listOf("low_battery" to "Low battery","thermal" to "Thermal","night_screen_off" to "Night / screen off","charging" to "Charging")){
                    FilterChip(selected=draft.trigger==id,onClick={draft=draft.copy(trigger=id)},enabled=!busy,label={Text(label)})
                }
            }
            if(draft.trigger=="low_battery"){
                Text("Threshold: ${draft.threshold}%")
                FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                    for(n in listOf(10,15,20,25,30))FilterChip(selected=draft.threshold==n,onClick={draft=draft.copy(threshold=n)},enabled=!busy,label={Text("$n%")})
                }
            }
            Text("Cooldown")
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                for(n in listOf(30,60,120,240))FilterChip(selected=draft.cooldown==n,onClick={draft=draft.copy(cooldown=n)},enabled=!busy,label={Text("$n min")})
            }
            OutlinedButton(enabled=!busy,onClick={action{
                val sample=withContext(Dispatchers.IO){PowerHistory.read(context).lastOrNull()}
                val prior=saved.takeIf{it.trigger==draft.trigger&&it.threshold==draft.threshold&&it.cooldown==draft.cooldown}?.last
                val preview=draft.copy(last=prior)
                result=if(sample==null)"Capture a battery sample first" else withContext(Dispatchers.IO){
                    val raw=NativeCore.evaluateAutomation(preview.json().toString(),sample.toString()) ?: error("Unavailable")
                    val obj=JSONObject(raw)
                    "Latest sample preview: "+obj.getString("status")+(if(obj.isNull("suggestion"))"" else " · "+obj.optString("suggestion"))
                }
            }}){Text("Preview latest sample")}
            Button(enabled=!busy,onClick={action{
                val candidate=draft
                val success=withContext(Dispatchers.IO){AdvisoryAutomation.save(context,candidate)}
                saved=withContext(Dispatchers.IO){AdvisoryAutomation.read(context)}
                draft=saved;result=if(success)"Advisory rule saved" else "Rule not saved"
            }}){Text("Save rule")}
            saved.suggestion?.let{Text("Last saved suggestion: $it",style=MaterialTheme.typography.bodySmall)}
            TextButton(enabled=!busy,onClick={action{saved=withContext(Dispatchers.IO){AdvisoryAutomation.read(context)};draft=saved;result="Rule state refreshed"}}){Text("Refresh rule state")}
            if(result.isNotBlank())Text(result,style=MaterialTheme.typography.bodySmall)
        }
    }
}
