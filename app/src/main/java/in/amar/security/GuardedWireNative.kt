package `in`.amar.security

/** All stateful calls are made by the owning VPN worker, never UI or probe thread. */
internal object GuardedWireNative {
    val available=runCatching{System.loadLibrary("amar_wireguard_transport")}.isSuccess
    external fun open(country:String):Boolean
    external fun switchPeer(country:String,secret:ByteArray,peer:ByteArray,psk:ByteArray,index:Int):Long
    external fun phase():Int
    external fun confirm(generation:Long,country:String):Boolean
    external fun reverify(generation:Long):Boolean
    external fun pause()
    external fun close()
    external fun operate(op:Int,generation:Long,data:ByteArray,length:Int,source:String):ByteArray?
}
