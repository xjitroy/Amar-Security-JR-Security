package `in`.amar.security

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileDescriptor

/** Borrows the service's nonblocking TUN descriptor; the service owns its close.
 * No VPN creation, consent bypass, or worker launch here. */
internal class AndroidTunIo(private val fd: FileDescriptor): TunIo {
    init {
        require(fd.valid())
        check(Os.fcntlInt(fd, OsConstants.F_GETFL, 0) and OsConstants.O_NONBLOCK != 0) {
            "TUN descriptor must be nonblocking"
        }
    }
    private val item = StructPollfd().apply { this.fd = this@AndroidTunIo.fd }
    private val pollSet = arrayOf(item)
    internal data class Ready(val read: Boolean, val write: Boolean)

    /** Used by owner with a bounded deadline. No writable interest without pending egress. */
    fun await(read: Boolean, write: Boolean, timeoutMs: Int): Ready {
        require(timeoutMs in 0..1000)
        var mask = 0
        if (read) mask = mask or OsConstants.POLLIN
        if (write) mask = mask or OsConstants.POLLOUT
        item.events = mask.toShort()
        item.revents = 0
        try { Os.poll(pollSet, timeoutMs) } catch (e: ErrnoException) {
            if (e.errno == OsConstants.EINTR) return Ready(false,false)
            throw e
        }
        val events = item.revents.toInt()
        check(events and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) == 0) {
            "TUN unavailable"
        }
        return Ready(read && events and OsConstants.POLLIN != 0,
            write && events and OsConstants.POLLOUT != 0)
    }

    override fun read(buffer: ByteArray): Int = try {
        val n = Os.read(fd, buffer, 0, buffer.size)
        if (n == 0) -1 else n
    } catch (e: ErrnoException) {
        if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) 0 else throw e
    }

    override fun write(packet: ByteArray, length: Int): Int = try {
        Os.write(fd, packet, 0, length)
    } catch (e: ErrnoException) {
        if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) 0 else throw e
    }
}
