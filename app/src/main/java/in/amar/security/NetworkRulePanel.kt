package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun NetworkRulePanel(active:Boolean){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    var rules by remember{mutableStateOf(NetworkRuleStore.read(c))}
    var expanded by remember{mutableStateOf(false)}
    var value by remember{mutableStateOf("")}
    var isDomain by remember{mutableStateOf(true)}
    var pending by remember{mutableStateOf<NetworkBlockRules?>(null)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    val scope=rememberCoroutineScope()
    fun save(next:NetworkBlockRules){
        busy=true
        scope.launch{
            try{
                if(withContext(Dispatchers.IO){NetworkRuleStore.save(c,next)}){rules=next;value="";message=""}
                else message=tr("Could not save rule","নিয়ম সংরক্ষণ হয়নি")
            }finally{busy=false}
        }
    }
    OutlinedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
        Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text(tr("Endpoint firewall","এন্ডপয়েন্ট ফায়ারওয়াল"),style=MaterialTheme.typography.titleMedium)
            Text(tr("Explicit block rules: ","নিজে বাছা ব্লক নিয়ম: ")+(rules.ips.size+rules.domains.size),style=MaterialTheme.typography.bodySmall)
            Text(tr("Applies to Local and guarded Normal VPN after reconnect. Standard Normal VPN does not enforce these rules. Exact IP blocks affect all apps; shared hosting may be affected. Domain rules only drop observed plain UDP DNS questions, not encrypted DNS, cached or direct-IP connections. No automatic country block.","পুনঃসংযোগের পর Local ও Guarded Normal VPN-এ প্রযোজ্য। Standard Normal VPN-এ নয়। নির্দিষ্ট IP ব্লকে সব অ্যাপ ও shared hosting প্রভাবিত হতে পারে। Domain নিয়ম শুধু দৃশ্যমান সাধারণ UDP DNS প্রশ্ন আটকায়; encrypted DNS, cached বা সরাসরি IP সংযোগ নয়। দেশ নিজে থেকে ব্লক হয় না।"),style=MaterialTheme.typography.bodySmall)
            MotionTextButton(onClick={expanded=!expanded}){Text(if(expanded)tr("Hide rules","নিয়ম লুকান")else tr("Manage rules","নিয়ম পরিচালনা"))}
            if(expanded){
                if(active)Text(tr("Disconnect VPN before editing.","পরিবর্তনের আগে VPN বন্ধ করুন।"),style=MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
                    FilterChip(selected=isDomain,onClick={isDomain=true;value=""},label={Text("Domain")},enabled=!active&&!busy)
                    FilterChip(selected=!isDomain,onClick={isDomain=false;value=""},label={Text("IP")},enabled=!active&&!busy)
                }
                OutlinedTextField(value=value,onValueChange={value=it.take(253)},singleLine=true,enabled=!active&&!busy,modifier=Modifier.fillMaxWidth(),label={Text(if(isDomain)"example.test" else "192.0.2.1")})
                MotionOutlinedButton(enabled=!active&&!busy&&value.isNotBlank(),onClick={
                    val next=if(isDomain){NetworkRuleStore.normalizeDomain(value)?.takeIf{rules.domains.size<NetworkRuleStore.limit()||it in rules.domains}?.let{rules.copy(domains=rules.domains+it)}}
                    else NetworkRuleStore.numeric(value)?.takeIf{rules.ips.size<NetworkRuleStore.limit()||it in rules.ips}?.let{rules.copy(ips=rules.ips+it)}
                    if(next==null)message=tr("Invalid endpoint or rule limit reached","ভুল এন্ডপয়েন্ট বা নিয়মের সীমা পূর্ণ") else pending=next
                }){Text(tr("Add block rule","ব্লক নিয়ম যোগ করুন"))}
                rules.ips.sortedBy{it.hostAddress}.forEach{ip->
                    Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween){Text(ip.hostAddress.orEmpty(),Modifier.weight(1f));MotionTextButton(enabled=!active&&!busy,onClick={save(rules.copy(ips=rules.ips-ip))}){Text(tr("Remove","সরান"))}}
                }
                rules.domains.sorted().forEach{d->
                    Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween){Text(d,Modifier.weight(1f));MotionTextButton(enabled=!active&&!busy,onClick={save(rules.copy(domains=rules.domains-d))}){Text(tr("Remove","সরান"))}}
                }
                if(message.isNotBlank())Text(message,color=MaterialTheme.colorScheme.error)
            }
        }
    }
    pending?.let{next->AlertDialog(onDismissRequest={pending=null},title={Text(tr("Confirm block rule","ব্লক নিয়ম নিশ্চিত করুন"))},text={Text(tr("This can interrupt legitimate apps or banking websites. Remove the rule and reconnect to restore access.","এতে বৈধ অ্যাপ বা ব্যাংকিং সাইটে সমস্যা হতে পারে। নিয়ম সরিয়ে আবার VPN চালু করলে আগের সংযোগ ফিরবে।"))},confirmButton={MotionTextButton(onClick={pending=null;if(!active&&!busy)save(next)},enabled=!active&&!busy){Text(tr("Confirm","নিশ্চিত করুন"))}},dismissButton={MotionTextButton(onClick={pending=null}){Text(tr("Cancel","বাতিল"))}})}
}
