package `in`.amar.security

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun FirewallStatusPanel() {
    val context=LocalContext.current
    val state by FirewallState.state.collectAsState()
    Column(verticalArrangement=Arrangement.spacedBy(4.dp)) {
        Text("Local firewall: "+state.phase,style=MaterialTheme.typography.bodyMedium)
        state.target?.let{Text(it,style=MaterialTheme.typography.bodySmall)}
        if(state.expiresElapsed!=null)Text("Time-limited session · ends automatically while service runs",style=MaterialTheme.typography.bodySmall)
        if(state.target!=null || state.phase=="Starting") {
            OutlinedButton(onClick={
                context.stopService(Intent(context,LocalFirewallService::class.java))
            }){Text("Stop firewall")}
        }
    }
}

@Composable
internal fun FirewallPanel(app:AppEntry) {
    val context=LocalContext.current
    val state by FirewallState.state.collectAsState()
    val udpReport by UdpEvidence.state.collectAsState()
    var forwardUdp by remember { mutableStateOf(false) }
    var reviewUdpEndpoints by remember { mutableStateOf(false) }
    var foregroundOnly by remember { mutableStateOf(false) }
    var eligible by remember { mutableStateOf(false) }
    var checked by remember { mutableStateOf(false) }
    var confirm by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var observe by remember { mutableStateOf(false) }
    var inspectDns by remember { mutableStateOf(false) }
    var minutes by remember { mutableIntStateOf(0) }
    var singleHost by remember { mutableStateOf(false) }
    var host by remember { mutableStateOf("") }
    var transport by remember { mutableStateOf("any") }
    var evidence by remember { mutableStateOf(DiscardSnapshot(null,emptyList(),emptyList(),false)) }
    var freshCount by remember { mutableIntStateOf(0) }
    LaunchedEffect(state.target,app.packageName){
        evidence=DiscardSnapshot(null,emptyList(),emptyList(),false);freshCount=0
        var seen=emptySet<String>()
        if(state.target==app.packageName&&DiscardEvidence.forApp(app.packageName).target==app.packageName){
            while(FirewallState.state.value.target==app.packageName){
                val next=DiscardEvidence.forApp(app.packageName)
                val addresses=next.ips.map{it.ip}.toSet()
                freshCount=(freshCount+addresses.count{it !in seen}).coerceAtMost(128)
                seen=addresses;evidence=next
                kotlinx.coroutines.delay(1000L)
            }
        }
    }
    LaunchedEffect(app.packageName,app.lastUpdated) {
        eligible=withContext(Dispatchers.IO){firewallEligible(context,app)}
        checked=true
    }
    fun start() {
        if(readVpnPolicy(context).startupBlocked){message="Existing VPN or policy evidence prevents startup. Review Android VPN settings first.";return}
        if(FirewallState.state.value.target!=null || FirewallState.state.value.phase=="Starting"){
            message="Stop the active firewall first";return
        }
        runCatching {
            FirewallState.update("Starting")
            LocalFirewallService.start(context,app,observe,minutes,if(singleHost)host.trim()else null,transport,observe&&inspectDns,forwardUdp,foregroundOnly,reviewUdpEndpoints)
        }.onFailure {
            FirewallState.update("Not started")
            message="Android refused firewall startup"
        }
    }
    val consent=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){ result ->
        pending=false
        if(result.resultCode==Activity.RESULT_OK) start() else message="VPN consent not granted"
    }
    Column(verticalArrangement=Arrangement.spacedBy(4.dp)) {
        Text("Local network control",style=MaterialTheme.typography.titleMedium)
        Text("Routes the selected app to a local discard or bounded UDP forwarding session. No intermediary server or packet logging. Other apps normally bypass it. Not yet device-certified.",style=MaterialTheme.typography.bodySmall)
        if(!checked)Text("Checking app eligibility…")
        else if(!eligible)Text("Not eligible: system, protected, shared UID or identity evidence unavailable.")
        Row{Checkbox(checked=forwardUdp,onCheckedChange={forwardUdp=it;if(it){singleHost=true;observe=false;inspectDns=false;if(minutes==0)minutes=15}else {foregroundOnly=false;reviewUdpEndpoints=false;host=host.substringBefore(',').take(45)}},enabled=!pending&&state.target==null&&state.phase!="Starting");Text("Experimental IPv4/IPv6 UDP forwarding test")}
        if(forwardUdp)Text("Up to eight explicit numeric IPv4 or IPv6 destinations. Other destinations should bypass the tunnel. TCP, fragments, IPv6 extension headers and oversized packets are not forwarded. Live socket evidence is not a full connection inventory.",style=MaterialTheme.typography.bodySmall)
        if(forwardUdp){
            Row{Checkbox(checked=reviewUdpEndpoints,onCheckedChange={reviewUdpEndpoints=it},enabled=!pending&&state.target==null&&state.phase!="Starting");Text("Review remote IP and port history (optional)")}
            if(reviewUdpEndpoints)Text("Records up to 64 remote IP/port pairs, actual datagrams sent and replies written, only in memory for this session. No packet content, source ports or export.",style=MaterialTheme.typography.bodySmall)
            Row{Checkbox(checked=foregroundOnly,onCheckedChange={foregroundOnly=it},enabled=!pending&&state.target==null&&state.phase!="Starting");Text("Forward UDP only with recent foreground evidence")}
            if(foregroundOnly)Text("Requires Usage Access. Recent activity evidence is checked approximately every second; screen lock, another observed foreground app, missing or older-than-2-minute evidence blocks forwarding and closes sockets. Long uninterrupted use may be blocked too. Multi-window and OS event delays limit accuracy.",style=MaterialTheme.typography.bodySmall)
        }
        Row{Checkbox(checked=singleHost,onCheckedChange={singleHost=it},enabled=!forwardUdp&&!pending&&state.target==null&&state.phase!="Starting");Text(if(forwardUdp)"Forward UDP for selected numeric IPs" else "Block only one numeric IP")}
        if(singleHost){
            OutlinedTextField(value=host,onValueChange={host=it.take(if(forwardUdp)384 else 45)},singleLine=!forwardUdp,enabled=!pending&&state.target==null&&state.phase!="Starting",label={Text(if(forwardUdp)"IPv4/IPv6 destinations, comma separated" else "IPv4 or IPv6 destination")})
            Text("No DNS name or CIDR; no duplicate hosts. Other routes are intended to bypass this tunnel; OEM behavior and DNS/shared-IP effects require testing.",style=MaterialTheme.typography.bodySmall)
        }
        OutlinedButton(enabled=eligible && (!singleHost||(if(forwardUdp)selectedUdpRoutes(host)!=null else NativeCore.numericHostRoute(host.trim())!=null)) && !pending && state.target==null && state.phase!="Starting",onClick={confirm=true}){
            Text(if(forwardUdp)"Start UDP forwarding test" else if(singleHost)"Block selected destination" else "Block selected app internet")
        }
        Text("Transport",style=MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement=Arrangement.spacedBy(4.dp)){
            for((id,label) in listOf("any" to "Any","wifi" to "Wi-Fi","mobile" to "Mobile"))FilterChip(selected=transport==id,enabled=state.target==null&&!pending&&state.phase!="Starting",onClick={transport=id},label={Text(label)})
        }
        Text("Selected-transport sessions stop when the visible default network changes or becomes unavailable. This is best-effort, not a persistent network rule.",style=MaterialTheme.typography.bodySmall)
        Text("Block duration",style=MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement=Arrangement.spacedBy(4.dp)){
            for(n in if(forwardUdp||observe)listOf(15,30,60)else listOf(0,15,30,60))FilterChip(selected=minutes==n,enabled=state.target==null&&!pending&&state.phase!="Starting",onClick={minutes=n},label={Text(if(n==0)"Manual" else "$n min")})
        }
        Row { Checkbox(checked=observe,onCheckedChange={observe=it;if(it&&minutes==0)minutes=15;if(!it)inspectDns=false},enabled=!forwardUdp&&state.target==null&&!pending&&state.phase!="Starting"); Text("Inspect sampled destination IPs during block (optional)") }
        if(observe)Row{
            Checkbox(checked=inspectDns,onCheckedChange={inspectDns=it},enabled=state.target==null&&!pending&&state.phase!="Starting")
            Text("Also inspect sampled plain DNS query names (optional; private)")
        }
        FirewallStatusPanel()
        VpnPolicyPanel()
        udpReport?.takeIf{it.target==app.packageName}?.let{r->
            Text("Live UDP socket evidence",style=MaterialTheme.typography.titleSmall)
            Text(r.destination+" · "+r.flows+" open local flows")
            r.foregroundAllowed?.let{Text(if(it)"Recent foreground evidence present"else "Forwarding paused: recent foreground evidence absent")}
            Text("Datagrams sent: ${r.sent} · replies written to tunnel: ${r.replies} · dropped: ${r.dropped}")
            Text("UDP payload sent: "+android.text.format.Formatter.formatFileSize(context,r.sentPayloadBytes)+" · reply payload written: "+android.text.format.Formatter.formatFileSize(context,r.replyPayloadBytes))
            Text("Payload bytes exclude protocol overhead and are not whole-app usage totals.",style=MaterialTheme.typography.bodySmall)
            Text("A socket send is not delivery proof. No remote server is used by Amar Security; packets are sent only to your chosen destination. No payload log.",style=MaterialTheme.typography.bodySmall)
            if(r.unsupportedTcp>0)Text("Recognized TCP packets dropped: ${r.unsupportedTcp} (TCP forwarding not enabled)",style=MaterialTheme.typography.bodySmall)
            r.endpointReview?.let{rows->
                Text("Observed remote endpoints (${rows.size}/64)",style=MaterialTheme.typography.titleSmall)
                if(rows.isEmpty())Text("No successful local socket send or tunnel reply observed yet.")
                if(r.endpointOverflow)Text("Review limit reached; new endpoints omitted. Session totals remain separate.",style=MaterialTheme.typography.bodySmall)
                for(row in rows.take(20)){
                    val age=((android.os.SystemClock.elapsedRealtime()-row.firstSeen).coerceAtLeast(0)/1000)
                    Text("${row.address} · UDP ${row.port} · ${row.sent} sent / ${row.replies} replies · first seen ${age}s ago",style=MaterialTheme.typography.bodySmall)
                }
                if(rows.size>20)Text("Showing 20 most recently observed endpoints.",style=MaterialTheme.typography.bodySmall)
            }
        }
        if(state.target==app.packageName&&evidence.target==app.packageName){
            Text("$freshCount first-seen sampled blocked IPs in this review",style=MaterialTheme.typography.titleSmall)
            Text("Live review of sampled discarded packet metadata only, not successful connections. Sampling can miss destinations. Cleared on stop.",style=MaterialTheme.typography.bodySmall)
            for(endpoint in evidence.ips.sortedByDescending{it.lastSeen}.take(20)){
                val age=((android.os.SystemClock.elapsedRealtime()-endpoint.firstSeen).coerceAtLeast(0)/1000)
                Text(endpoint.ip+" · "+endpoint.samples+" samples · first seen "+age+"s ago")
            }
            if(evidence.flows.isNotEmpty()){
                Text("Sampled blocked TCP / UDP destinations",style=MaterialTheme.typography.titleSmall)
                evidence.flows.sortedByDescending{it.lastSeen}.take(20).forEach{flow->Text("${flow.ip} · ${flow.transport} ${flow.port} · ${flow.samples} samples · UID matched ${flow.ownerMatches} / unknown ${flow.ownerUnknown}",style=MaterialTheme.typography.bodySmall)}
                if(evidence.flowOverflow)Text("Metadata limit reached; additional endpoints omitted.")
                Text("These packets were discarded, not forwarded or confirmed as connections.",style=MaterialTheme.typography.bodySmall)
            }
            if(evidence.inspectDns){
                Text("Sampled plain DNS questions",style=MaterialTheme.typography.titleSmall)
                Text("Only uncompressed UDP queries to port 53 in discarded packets. Not resolved IPs or browsing history. Encrypted, fragmented and unsupported traffic is not decoded.",style=MaterialTheme.typography.bodySmall)
                for(q in evidence.dns.sortedByDescending{it.lastSeen}.take(20))Text(q.name+" · "+q.samples+" samples",style=MaterialTheme.typography.bodySmall)
            }
        }
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text((if(forwardUdp)"Test UDP forwarding for " else "Block internet for ")+app.label+"?")},
        text={Text(if(forwardUdp)"For ${app.label}, forward supported IPv4 or IPv6 UDP datagrams only to these explicit numeric destinations: ${host.trim()}. Use protected local sockets on the currently visible network. Other protocols to those addresses may stop working. Android may replace another VPN. Stop ends the session and clears its counters. No always-on or lockdown. Foreground-only evidence gate: $foregroundOnly. Optional in-memory IP/port history: $reviewUdpEndpoints. Duration: ${if(minutes==0)"manual stop"else "$minutes minutes"}." else "This discards routed traffic for the selected app while the local VPN is active. Scope: ${if(singleHost)host.trim() else "all IPv4 and IPv6 destinations"}. Notifications and sync may stop. Android permits only one VPN per profile; this may replace another VPN. Stop the firewall to remove the block. Duration: ${if(minutes==0)"until manually stopped" else "$minutes minutes (best effort while service runs)"}. No timed restart. Transport: $transport; on change or ambiguous evidence the selected-transport session stops. No always-on or lockdown mode is supported. If destination inspection is selected, up to 128 sampled IPs are kept only in memory until stop. If DNS inspection is separately selected, up to 64 query names are kept in memory; names may reveal private interests. No data is exported or sent.")},
        confirmButton={TextButton(onClick={
            confirm=false
            runCatching {
                if(readVpnPolicy(context).startupBlocked){message="Existing VPN or policy evidence prevents startup. Review Android VPN settings.";return@runCatching}
                val request=VpnService.prepare(context)
                if(request==null)start() else {pending=true;consent.launch(request)}
            }.onFailure{pending=false;message="VPN setup unavailable"}
        }){Text("Continue")}},
        dismissButton={TextButton(onClick={confirm=false}){Text("Cancel")}})
}
