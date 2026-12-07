package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class RowState(val app:AppEntry,val mode:String,val recovery:Boolean=false)
@Composable internal fun SimpleControlList(notification:Boolean,kind:Int,apps:List<AppEntry>?,ready:Boolean,refresh:Int,connect:()->Unit){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var nativeOnly by remember{mutableStateOf(false)}
    if(!ready||nativeOnly){
        NativeControlList(notification,kind,apps,refresh,ready,{
            if(ready)nativeOnly=false else connect()
        })
        return
    }
    val scope=rememberCoroutineScope()
    val policy=remember(c){SimplePolicyStore(c)}
    val notifications=remember(c){NotificationChangeStore(c)}
    var rows by remember{mutableStateOf<List<RowState>>(emptyList())}
    var selected by remember{mutableStateOf(setOf<String>())}
    var pending by remember{mutableStateOf(mapOf<String,String>())}
    var search by remember{mutableStateOf("")}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    var confirm by remember{mutableStateOf<String?>(null)}
    var reload by remember{mutableIntStateOf(0)}
    var restoreRow by remember{mutableStateOf<RowState?>(null)}
    LaunchedEffect(apps,ready,refresh,reload){
        rows=emptyList();selected=emptySet();pending=emptyMap()
        if(!ready||apps==null)return@LaunchedEffect
        busy=true
        try{
            val observed=withBackgroundService(c){service->
                buildList{
                    for(a in apps){
                        kotlin.coroutines.coroutineContext.ensureActive()
                        val sig=a.signatureSha256 ?: continue
                        if(a.system||!a.uniqueUid||!a.enabled)continue
                        val state=if(notification){
                            if(!notifications.canChange(a))null else service.readNotifications(a.packageName)
                        }else service.readSimplePolicy(a.packageName,a.uid,sig,a.lastUpdated,kind)
                        if(state!=null&&(if(notification)state.substringBefore('|') in setOf("on","off") else validSimpleState(kind,state))){
                            val hasRecovery=runCatching{
                                if(notification)notifications.read(a)!=null else policy.record(a,kind)!=null||
                                    kind==0&&BackgroundChangeStore(c).read(a)!=null
                            }.getOrDefault(true)
                            add(RowState(a,state,hasRecovery))
                        }
                    }
                }
            }
            rows=observed.orEmpty()
            if(observed==null)message=tr("Control evidence unavailable","কন্ট্রোল তথ্য পাওয়া যায়নি")
        }finally{busy=false}
    }
    val visible=remember(rows,search){rows.filter{it.app.label.contains(search,true)||it.app.packageName.contains(search,true)}}
    fun label(value:String)=when(value){
        "restricted"->tr("Restrict","বন্ধ")
        "smart"->tr("Smart","স্মার্ট")
        "always"->tr("Always","সবসময়")
        "blocked"->tr("Block","বন্ধ")
        "default"->tr("Default","ডিফল্ট")
        "exempt"->tr("Allow","অনুমতি")
        "on"->"ON"
        else->"OFF"
    }
    val modes=if(kind==0)listOf("restricted","smart","always")else listOf("blocked","default","exempt")
    Column(Modifier.fillMaxSize(),verticalArrangement=Arrangement.spacedBy(8.dp)){
        MotionTextButton(onClick={nativeOnly=true},enabled=!busy,modifier=Modifier.heightIn(min=48.dp)){Text(tr("Android settings mode · no Shizuku needed","Android সেটিংস মোড · Shizuku লাগবে না"))}
        Text(if(notification)tr("Select apps and confirm ON or OFF.","অ্যাপ বেছে ON বা OFF নিশ্চিত করুন।")
            else if(kind==0)tr("Android policy: Restrict / Smart optimized / Doze exemption. OEM behavior may differ.","Android পলিসি: বন্ধ / স্মার্ট অপ্টিমাইজ / Doze exemption। OEM ভিন্ন হতে পারে।")
            else tr("Metered background data only; foreground mobile access is not blocked.","শুধু মিটারড ব্যাকগ্রাউন্ড ডেটা; সামনে চলা মোবাইল ডেটা বন্ধ হয় না।"),style=MaterialTheme.typography.bodySmall)
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
        OutlinedTextField(search,{search=it},singleLine=true,label={Text(tr("Search apps","অ্যাপ খুঁজুন"))},modifier=Modifier.fillMaxWidth())
        if(notification){
            Row(verticalAlignment=Alignment.CenterVertically){
                MotionCheckbox(checked=visible.isNotEmpty()&&visible.all{it.app.packageName in selected},enabled=!busy,onCheckedChange={v->selected=if(v)selected+visible.map{it.app.packageName}else selected-visible.map{it.app.packageName}.toSet()})
                Text(tr("Select all · ${selected.size}","সব নির্বাচন · ${selected.size}"))
            }
            Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
                MotionButton(enabled=!busy&&selected.isNotEmpty(),onClick={confirm="off"},modifier=Modifier.weight(1f).heightIn(min=48.dp)){Text("OFF")}
                MotionOutlinedButton(enabled=!busy&&selected.isNotEmpty(),onClick={confirm="on"},modifier=Modifier.weight(1f).heightIn(min=48.dp)){Text("ON")}
            }
        }else{
            MotionButton(enabled=!busy&&pending.isNotEmpty(),onClick={confirm="apply"},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Apply ${pending.size} changes"," ${pending.size} পরিবর্তন প্রয়োগ"))}
            Row(verticalAlignment=Alignment.CenterVertically){
                Spacer(Modifier.weight(1f))
                for(m in modes)Box(Modifier.width(72.dp),contentAlignment=Alignment.Center){Text(label(m),style=MaterialTheme.typography.labelSmall)}
            }
        }
        if(!busy&&rows.isEmpty())Text(tr("No supported apps detected. Unsupported and protected apps are excluded.","সমর্থিত অ্যাপ পাওয়া যায়নি। অসমর্থিত ও সুরক্ষিত অ্যাপ বাদ।"))
        LazyColumn(Modifier.weight(1f)){
            items(visible,key={it.app.packageName}){r->
                Row(Modifier.fillMaxWidth().padding(vertical=3.dp),verticalAlignment=Alignment.CenterVertically){
                    if(notification)MotionCheckbox(checked=r.app.packageName in selected,enabled=!busy,onCheckedChange={v->selected=if(v)selected+r.app.packageName else selected-r.app.packageName})
                    Column(Modifier.weight(1f)){
                        Text(r.app.label,style=MaterialTheme.typography.bodyMedium)
                        if(notification)Text(label(r.mode.substringBefore('|')),style=MaterialTheme.typography.labelSmall)
                        if(r.recovery)MotionTextButton(enabled=!busy,onClick={restoreRow=r},contentPadding=PaddingValues(0.dp),modifier=Modifier.heightIn(min=48.dp)){Text(tr("Undo","ফেরান"),style=MaterialTheme.typography.labelSmall)}
                    }
                    if(!notification)for(m in modes)Box(Modifier.width(72.dp),contentAlignment=Alignment.Center){
                        MotionCheckbox(checked=(pending[r.app.packageName]?:r.mode)==m,enabled=!busy,onCheckedChange={v->
                            if(v)pending=if(m==r.mode)pending-r.app.packageName else pending+(r.app.packageName to m)
                        })
                    }
                }
                HorizontalDivider()
            }
        }
    }
    restoreRow?.let{r->
        AlertDialog(onDismissRequest={restoreRow=null},title={Text(tr("Restore original settings?","আগের সেটিং ফিরিয়ে আনবেন?"))},
            text={Text(r.app.label+" · "+tr("Identity and current state must match recovery evidence. No external changes will be overwritten knowingly.","পরিচয় ও বর্তমান অবস্থা সংরক্ষিত তথ্যের সঙ্গে মিলতে হবে।"))},
            confirmButton={MotionTextButton(onClick={
                restoreRow=null;busy=true
                scope.launch{
                    try{
                        message=if(notification){
                            val rec=notifications.read(r.app)
                            if(rec==null)"No saved record"else notifications.undo(r.app,rec.json().toString())
                        }else{
                            val rec=policy.record(r.app,kind)
                            if(rec!=null)policy.restore(r.app,kind,rec.json().toString())
                            else if(kind==0)BackgroundChangeStore(c).undo(r.app)else "No saved record"
                        }
                    }catch(e:CancellationException){throw e}catch(_:Exception){message=tr("Restore unavailable; record retained","ফেরানো সম্ভব নয়; রেকর্ড রাখা হয়েছে")}
                    finally{busy=false;reload++}
                }
            }){Text(tr("Restore","ফেরান"))}},dismissButton={MotionTextButton(onClick={restoreRow=null}){Text(tr("Cancel","বাতিল"))}})
    }
    confirm?.let{action->
        val plan=rows.mapNotNull{r->
            val target=if(notification){if(r.app.packageName in selected)action else null}else pending[r.app.packageName]
            if(target==null||target==r.mode.substringBefore('|'))null else r to target
        }
        AlertDialog(onDismissRequest={confirm=null},title={Text(tr("Confirm ${plan.size} changes"," ${plan.size} পরিবর্তন নিশ্চিত করুন"))},
            text={Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
                Text(tr("Messages, sync or background work may be affected. Only supported targets are changed; original settings are recorded.","মেসেজ, সিঙ্ক বা ব্যাকগ্রাউন্ড কাজ ব্যাহত হতে পারে। শুধু সমর্থিত অ্যাপ বদলাবে; আগের সেটিং সংরক্ষিত হবে।"))
                val important=plan.filter{(r,target)->target in setOf("off","restricted","blocked")&&autostartWarning(r.app.packageName,r.app.protectionStatus,r.app.system)}
                if(important.isNotEmpty())Text(tr("Important apps: ","গুরুত্বপূর্ণ অ্যাপ: ")+important.take(5).joinToString(", "){it.first.app.label},color=MaterialTheme.colorScheme.error)
            }},
            confirmButton={MotionTextButton(enabled=plan.isNotEmpty(),onClick={
                confirm=null;busy=true
                scope.launch{
                    var passed=0;var failed=0
                    try{
                        for((r,target) in plan){
                            ensureActive()
                            val success=try{
                                if(notification){
                                    val record=notifications.read(r.app)
                                    if(record!=null&&record.matches(r.app)&&record.before.startsWith(target+"|")){
                                        notifications.undo(r.app,record.json().toString())
                                        notifications.current(r.app)?.substringBefore('|')==target
                                    }else notifications.change(r.app,r.mode,target=="on")==NotificationOutcome.VERIFIED
                                }else policy.change(r.app,kind,r.mode,target)=="VERIFIED"
                            }catch(e:CancellationException){throw e}catch(_:Exception){false}
                            if(success)passed++ else{failed++;break}
                        }
                    }finally{
                        busy=false;message=tr("Verified: $passed · Failed: $failed · Remaining: ${plan.size-passed-failed}","যাচাইকৃত: $passed · ব্যর্থ: $failed · বাকি: ${plan.size-passed-failed}");reload++
                    }
                }
            }){Text(tr("Confirm","নিশ্চিত"))}},
            dismissButton={MotionTextButton(onClick={confirm=null}){Text(tr("Cancel","বাতিল"))}})
    }
}
