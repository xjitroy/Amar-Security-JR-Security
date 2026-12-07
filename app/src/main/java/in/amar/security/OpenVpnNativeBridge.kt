package `in`.amar.security

/**
 * Candidate OpenVPN3 JNI adapter. Not used by the live VPN controller until
 * native ABI, Android packet-relay/country gate and leak tests pass.
 * A linkState(true) is TLS link state ONLY, never permission to forward apps.
 */
internal object OpenVpnNativeBridge {
    // No loading or execution in ordinary sessions; future qualified controller
    // must load explicitly from its verified packaged native library.
    fun load():Boolean=runCatching{System.loadLibrary("amar_openvpn_transport")}.isSuccess
    external fun evaluate(profile:ByteArray):Int
    external fun run(profile:ByteArray,username:ByteArray,password:ByteArray,callback:Callbacks):Int
    external fun stop()
    interface Callbacks {
        fun protectSocket(fd:Int,remote:String,ipv6:Boolean):Boolean
        fun beginRelay():Boolean
        fun addAddress(ip:String,prefix:Int,ipv6:Boolean):Boolean
        fun setMtu(mtu:Int):Boolean
        /** Return a fresh engine-facing packet socket, never the Android TUN. */
        fun establishRelay():Int
        fun linkState(connected:Boolean)
        fun closeGate()
    }
}
