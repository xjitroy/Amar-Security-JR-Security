package `in`.amar.security

import java.nio.channels.SelectionKey

/** Pure policy: do not subscribe to always-writable sockets without pending bytes. */
internal fun tcpInterestMask(connected: Boolean, eof: Boolean, writeClosed: Boolean,
    wantsRead: Boolean, wantsWrite: Boolean): Int {
    if (!connected) return SelectionKey.OP_CONNECT
    var mask = 0
    if (!eof && wantsRead) mask = mask or SelectionKey.OP_READ
    if (!writeClosed && wantsWrite) mask = mask or SelectionKey.OP_WRITE
    return mask
}

/** Absolute monotonic deadlines; at most one second before checking eligibility again. */
internal fun tcpWaitMillis(now: Long, deadline: Long, connectDeadline: Long?): Long {
    require(now >= 0)
    val until = minOf(deadline, connectDeadline ?: Long.MAX_VALUE)
    return if (until <= now) 0L else (until - now).coerceAtMost(1000L)
}
