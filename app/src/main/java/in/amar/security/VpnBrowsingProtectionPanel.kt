package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable internal fun VpnBrowsingProtectionPanel(active:Boolean){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    var enabled by remember{mutableStateOf(VpnBrowsingProtection.enabled(c))}
    var feedBlocking by remember{mutableStateOf(VpnBrowsingProtection.feedBlocking(c))}
    OutlinedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
        Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text(tr("Browsing & Banking Security","ব্রাউজিং ও ব্যাংকিং সিকিউরিটি"),style=MaterialTheme.typography.titleMedium)
            Row(verticalAlignment=Alignment.CenterVertically){
                Text(tr("Malware & phishing DNS","ম্যালওয়্যার ও ফিশিং DNS"),modifier=Modifier.weight(1f))
                Switch(checked=enabled,enabled=!active,onCheckedChange={enabled=it;VpnBrowsingProtection.setEnabled(c,it)})
            }
            Text(tr("Both VPN modes use free Cloudflare malware-filtering DNS when enabled. Cloudflare receives DNS queries; Local VPN sends them over the underlying network, Normal VPN through its tunnel. This is not a guarantee of encrypted DNS or blocking every harmful site. Browser Secure DNS, Private DNS and direct IP connections may bypass domain filtering.","চালু থাকলে দুই VPN-এ বিনামূল্যের Cloudflare ম্যালওয়্যার-ফিল্টারিং DNS ব্যবহৃত হয়। Cloudflare DNS প্রশ্ন পায়; লোকাল VPN মূল নেটওয়ার্কে ও Normal VPN টানেলের মাধ্যমে পাঠায়। সব DNS এনক্রিপ্টেড বা সব ক্ষতিকর সাইট বন্ধ হওয়ার নিশ্চয়তা নয়। Browser Secure DNS, Private DNS ও সরাসরি IP সংযোগ ফিল্টার এড়াতে পারে।"),style=MaterialTheme.typography.bodySmall)
            Row(verticalAlignment=Alignment.CenterVertically){
                Text(tr("Block known threat endpoints","পরিচিত ক্ষতিকর এন্ডপয়েন্ট আটকান"),modifier=Modifier.weight(1f))
                Switch(checked=feedBlocking,enabled=!active,onCheckedChange={feedBlocking=it;VpnBrowsingProtection.setFeedBlocking(c,it)})
            }
            Text(tr("Local and Guarded Normal VPN drop exact known C2 IPv4 addresses and visible DNS questions from fresh validated feeds. No country-based block. Missing or expired feeds do not block. Shared IPs and false positives may affect legitimate apps; disable this option and reconnect if necessary. Standard mode lacks feed blocking.","Local ও Guarded Normal VPN সতেজ যাচাইকৃত তালিকার নির্দিষ্ট C2 IPv4 ও দৃশ্যমান DNS প্রশ্ন আটকায়। দেশভিত্তিক ব্লক নয়। অনুপলব্ধ বা মেয়াদোত্তীর্ণ তালিকায় ব্লক নয়। shared IP বা ভুল শনাক্তকরণে বৈধ অ্যাপ প্রভাবিত হতে পারে; প্রয়োজনে বন্ধ করে পুনঃসংযোগ করুন। Standard mode-এ এই ফিল্টার নেই।"),style=MaterialTheme.typography.bodySmall)
            Text(tr("Banking compatibility: HTTPS and certificate validation remain untouched. No banking credentials, PIN or OTP inspection; no automatic app exclusions. A bank may independently reject VPN or foreign IP addresses. Prefer local mode if a remote VPN is rejected. If DNS filtering causes a verified compatibility issue, disconnect, adjust the filter and reconnect.","ব্যাংকিং সামঞ্জস্য: HTTPS ও certificate যাচাই অপরিবর্তিত। ব্যাংকিং credentials, PIN বা OTP পরীক্ষা নয়; নিজে থেকে কোনো অ্যাপ বাদ দেওয়া হয় না। ব্যাংক VPN বা বিদেশি IP প্রত্যাখ্যান করতে পারে। Remote VPN প্রত্যাখ্যাত হলে Local mode চেষ্টা করুন। DNS ফিল্টারে সামঞ্জস্য সমস্যা নিশ্চিত হলে সংযোগ বন্ধ করে ফিল্টার বদলে পুনঃসংযোগ করুন।"),style=MaterialTheme.typography.bodySmall)
            if(active)Text(tr("Disconnect VPN to change this setting.","সেটিংস পরিবর্তনের আগে VPN বন্ধ করুন।"),style=MaterialTheme.typography.labelSmall)
        }
    }
}
