package `in`.amar.security

import java.util.Base64
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale

/** Structural inspection only; never passes remote directives to a process.
 * An eventual OpenVPN client must independently validate TLS, routes and pushes.
 * No connection or server trust is established by this parser. */
internal data class GateProfileMetadata(val transport:String,val port:Int)
internal object VpnGateProfilePreflight{
    /** Return only a validated public provider profile. Caller owns/wipes bytes.
     * Enforce explicit server certificate purpose. Never weaken TLS for legacy relays. */
    internal fun decodeCandidate(encoded:String,listedIp:String,listedHost:String):ByteArray? {
        val metadata=inspect(encoded,listedIp,listedHost)?:return null
        val bytes=runCatching{Base64.getDecoder().decode(encoded)}.getOrNull()?:return null
        try{
            val text=Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
            if(!text.lineSequence().any{it.trim()=="remote-cert-tls server"})return null
            // All directives must pass the same narrow parser. Inline certificate
            // material is untrusted until the actual OpenVPN TLS handshake.
            if(inspectText(text,listedIp,listedHost)!=metadata)return null
            return bytes.copyOf()
        }catch(_:Exception){return null}finally{bytes.fill(0)}
    }
    private val blocks=setOf("ca","cert","key","tls-auth","tls-crypt")
    private val safeDirectives=setOf("client","dev","proto","remote","resolv-retry","nobind","persist-key","persist-tun",
        "cipher","data-ciphers","data-ciphers-fallback","auth","verb","mute","remote-cert-tls","verify-x509-name",
        "tls-version-min","auth-nocache","key-direction","connect-retry","connect-retry-max","connect-timeout",
        "reneg-sec","explicit-exit-notify","pull","redirect-gateway","auth-user-pass","mssfix","tun-mtu",
        "ping","ping-restart","keepalive","route-delay","sndbuf","rcvbuf","float","comp-lzo","compress")
    private val transports=setOf("udp","udp4","udp6","tcp","tcp-client","tcp4-client","tcp6-client")
    internal fun inspect(encoded:String,listedIp:String,listedHost:String):GateProfileMetadata?=runCatching{
        check(encoded.length in 1..87384)
        val bytes=Base64.getDecoder().decode(encoded)
        try{
            check(bytes.size in 1..65536)
            val profile=Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
            inspectText(profile,listedIp,listedHost)
        }finally{bytes.fill(0)}
    }.getOrNull()
    internal fun inspectText(profile:String,listedIp:String,listedHost:String):GateProfileMetadata?=runCatching{
        check(profile.length in 1..65536&&profile.none{it=='\u0000'||(it.isISOControl()&&it!='\n'&&it!='\r'&&it!='\t')})
        var inline:String?=null
        val seen=mutableSetOf<String>()
        var client=false;var tun=false;var proto:String?=null;var remote:List<String>?=null
        var lines=0
        for(raw in profile.lineSequence()){
            check(++lines<=2048&&raw.length<=4096)
            val line=raw.trim()
            if(inline!=null){
                if(line=="</$inline>"){inline=null;continue}
                check(!line.startsWith("<")) // No nested blocks or directives.
                continue
            }
            if(line.isBlank()||line.startsWith("#")||line.startsWith(";"))continue
            if(line.startsWith("<")){
                val tag=line.removePrefix("<").removeSuffix(">")
                check(line=="<$tag>"&&tag in blocks&&seen.add(tag))
                inline=tag;continue
            }
            // Reject quotes, escapes, inline comments and file references for this narrow intake.
            check(line.none{it in listOf('"','\'','\\','#',';')})
            val t=line.split(Regex("\\s+"))
            val command=t.first().lowercase(Locale.ROOT)
            check(command in safeDirectives)
            when(command){
                "client"->{check(t.size==1&&!client);client=true}
                "dev"->{check(t==listOf("dev","tun")&&!tun);tun=true}
                "proto"->{check(t.size==2&&t[1] in transports&&proto==null);proto=t[1]}
                "remote"->{check(t.size in 3..4&&remote==null);remote=t}
                "auth-user-pass"->check(t.size==1)
                "tls-version-min"->check(t.size==2&&t[1] in setOf("1.2","1.3"))
                "remote-cert-tls"->check(t==listOf("remote-cert-tls","server"))
                "comp-lzo"->check(t==listOf("comp-lzo","no"))
                "compress"->check(t==listOf("compress","stub-v2")||t==listOf("compress","stub"))
            }
        }
        check(inline==null&&client&&tun&&"ca" in seen)
        val r=remote?:error("No endpoint")
        val endpoint=r[1].lowercase(Locale.ROOT)
        val ip=listedIp.trim().lowercase(Locale.ROOT)
        val host=listedHost.trim().lowercase(Locale.ROOT)
        // Numeric IPv4 or exact VPN Gate published host only. Do not accept
        // arbitrary alternate host names or infer an IP country from this.
        val ipOk=ip.split('.').let{it.size==4&&it.all{part->part.length in 1..3&&part.all(Char::isDigit)&&part.toIntOrNull() in 0..255}}
        check((ipOk&&endpoint==ip)||((host.endsWith(".opengw.net")||host.endsWith(".v4.open.ad.jp"))&&endpoint==host))
        val port=r[2].toIntOrNull()?.takeIf{it in 1..65535}?:error("Bad port")
        val transport=if(r.size==4)r[3]else proto?:error("No explicit protocol")
        check(transport in transports)
        GateProfileMetadata(if(transport.startsWith("udp"))"UDP" else "TCP",port)
    }.getOrNull()
}
