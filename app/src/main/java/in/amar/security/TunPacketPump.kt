package `in`.amar.security

/** Packet-oriented, not a byte stream. Single worker owns these buffers. */
internal interface TunIo {
    /** 0 = would block/interrupted, -1 = closed, positive = packet length. */
    fun read(buffer: ByteArray): Int
    /** 0 = would block/interrupted, positive = bytes written. */
    fun write(packet: ByteArray, length: Int): Int
}
internal enum class TunStep { IDLE, PROGRESS, BACKPRESSURE, DROPPED, FAILED }

/**
 * Holds at most one packet pending ingress acceptance and one pending egress
 * write. No payload logging or persistence. Stop is sticky.
 */
internal class TunPacketPump(private val io: TunIo, private val eligible: () -> Boolean): AutoCloseable {
    companion object { const val MTU = 1500 }
    private val incoming = ByteArray(MTU+1)
    private val outgoing = ByteArray(MTU)
    private var inLength = 0
    private var outLength = 0
    private var closed = false
    val canRead: Boolean get() = !closed && inLength == 0
    val hasIngress: Boolean get() = !closed && inLength > 0
    val wantsWrite: Boolean get() = !closed && outLength > 0
    private fun checkSession(): Boolean {
        if (closed) return false
        if (!runCatching { eligible() }.getOrDefault(false)) { close(); return false }
        return true
    }
    /** Sink must copy synchronously when returning true; false retains the packet. */
    fun readStep(ready: Boolean, accept: (ByteArray, Int) -> Boolean): TunStep {
        if (!checkSession()) return TunStep.FAILED
        return try {
            if (inLength == 0) {
                if (!ready) return TunStep.IDLE
                val n = io.read(incoming)
                if (n == 0) return TunStep.IDLE
                if (n < 0 || n > incoming.size) { close(); return TunStep.FAILED }
                if (n !in 20..MTU) {
                    incoming.fill(0)
                    return TunStep.DROPPED
                }
                inLength = n
            }
            if (!checkSession()) return TunStep.FAILED
            if (!accept(incoming, inLength)) return TunStep.BACKPRESSURE
            incoming.fill(0)
            inLength = 0
            TunStep.PROGRESS
        } catch (_: Exception) { close(); TunStep.FAILED }
    }
    /** True means copied into the sole egress slot, not yet delivered. */
    fun queueEgress(packet: ByteArray, length: Int): Boolean {
        if (!checkSession() || outLength != 0 || length !in 20..MTU || length > packet.size) return false
        packet.copyInto(outgoing, 0, 0, length)
        outLength = length
        return true
    }
    /** A short positive write must never be retried as a second IP packet. */
    fun writeStep(ready: Boolean): TunStep {
        if (!checkSession()) return TunStep.FAILED
        if (!ready || outLength == 0) return TunStep.IDLE
        return try {
            when (io.write(outgoing, outLength)) {
                0 -> TunStep.BACKPRESSURE
                outLength -> {
                    outgoing.fill(0)
                    outLength = 0
                    TunStep.PROGRESS
                }
                else -> { close(); TunStep.FAILED }
            }
        } catch (_: Exception) { close(); TunStep.FAILED }
    }
    override fun close() {
        closed = true
        incoming.fill(0); outgoing.fill(0)
        inLength = 0; outLength = 0
    }
}
