package `in`.amar.security

import android.net.Network
import android.net.InetAddresses
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

internal data class ProbeFlow(val generation:Long,val local:InetSocketAddress,val remote:InetSocketAddress)
internal data class ProbeResult(val generation:Long,val country:String?)

/** The probe's socket is explicitly bound to the VPN network and not protected.
 * Only its exact TCP tuple is admitted by the data plane before verification.
 * DNS is unnecessary: the numeric Cloudflare endpoint is used with normal
 * platform TLS trust and HTTPS hostname verification. */
internal class GuardedVpnProbe {
    private val remote=InetSocketAddress(InetAddresses.parseNumericAddress("1.1.1.1"),443)
    val flow=AtomicReference<ProbeFlow?>(null)
    val result=AtomicReference<ProbeResult?>(null)
    private val socket=AtomicReference<Socket?>(null)
    private var worker:Thread?=null
    private val cancelled=AtomicBoolean(false)
    fun start(network:Network,local:InetAddress,generation:Long){
        check(worker==null)
        worker=Thread({
            val country=runCatching{
                Socket().use{raw->
                    socket.set(raw)
                    check(!cancelled.get())
                    network.bindSocket(raw)
                    raw.bind(InetSocketAddress(local,0))
                    raw.soTimeout=5000
                    flow.set(ProbeFlow(generation,InetSocketAddress(local,raw.localPort),remote))
                    check(!cancelled.get())
                    raw.connect(remote,5000)
                    val factory=SSLSocketFactory.getDefault() as SSLSocketFactory
                    (factory.createSocket(raw,"one.one.one.one",443,true) as SSLSocket).use tlsBlock@{tls->
                        tls.soTimeout=5000
                        val parameters=tls.sslParameters
                        parameters.endpointIdentificationAlgorithm="HTTPS"
                        tls.sslParameters=parameters
                        tls.startHandshake()
                        tls.outputStream.write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nAccept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        tls.outputStream.flush()
                        val input=tls.inputStream.buffered()
                        val headers=linkedMapOf<String,String>()
                        fun line(max:Int):String{
                            val out=java.io.ByteArrayOutputStream()
                            while(out.size()<max){
                                val b=input.read();check(b>=0)
                                if(b==10){val value=out.toString("US-ASCII");check(value.endsWith("\r"));return value.dropLast(1)}
                                out.write(b)
                            }
                            error("Response line too long")
                        }
                        check(line(256).matches(Regex("HTTP/1\\.[01] 200( .*)?")))
                        var total=0
                        while(true){
                            val l=line(2048);total+=l.length+2;check(total<=8192)
                            if(l.isEmpty())break
                            val i=l.indexOf(':');check(i>0)
                            val name=l.substring(0,i).lowercase(java.util.Locale.ROOT)
                            val value=l.substring(i+1).trim()
                            check(headers.put(name,value)==null||name !in setOf("content-length","transfer-encoding"))
                        }
                        check(headers["content-encoding"]==null||headers["content-encoding"]=="identity")
                        val body=java.io.ByteArrayOutputStream()
                        fun readExact(n:Int){check(n>=0&&body.size()+n<=4096);repeat(n){val b=input.read();check(b>=0);body.write(b)}}
                        when{
                            headers["transfer-encoding"]?.equals("chunked",true)==true->{
                                check(headers["content-length"]==null)
                                repeat(128){
                                    val n=line(64).substringBefore(';').toIntOrNull(16)?:error("Bad chunk")
                                    if(n==0)return@tlsBlock VpnExitCountry.parse(body.toString("UTF-8"))
                                    readExact(n);check(line(2).isEmpty())
                                };error("Too many chunks")
                            }
                            headers["transfer-encoding"]!=null->error("Unsupported response")
                            headers["content-length"]!=null->readExact(headers.getValue("content-length").toInt())
                            else->{while(true){val b=input.read();if(b<0)break;check(body.size()<4096);body.write(b)}}
                        }
                        VpnExitCountry.parse(body.toString("UTF-8"))
                    }
                }
            }.getOrNull()
            flow.set(null);socket.set(null)
            if(!cancelled.get())result.set(ProbeResult(generation,country))
        },"vpn-exit-probe").apply{start()}
    }
    fun stop(){
        cancelled.set(true)
        runCatching{socket.getAndSet(null)?.close()}
        worker?.interrupt()
        runCatching{worker?.join(250)}
        // A late result is tied to this instance and its generation; never reused.
        flow.set(null)
    }
}
