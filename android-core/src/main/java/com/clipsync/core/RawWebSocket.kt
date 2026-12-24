package com.clipsync.core

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * A small WebSocket client (RFC 6455) over a plain socket, for talking to a device on the same network.
 *
 * Why not OkHttp: Android's network security policy blocks cleartext (ws://) for the HTTP stacks, and switching that
 * on would weaken the app's HTTPS-only rule for everything else. A raw socket is not subject to it. What travels here is
 * already encrypted and authenticated by [LanProtocol]; this class only moves text messages.
 *
 * Text messages only (that is all the protocol uses); fragments are put together; ping is answered; at most
 * [maxMessage] bytes per message. Reading is blocking: call [readText] from one thread, [sendText] from any.
 */
internal class RawWebSocket(private val host: String, private val port: Int, @Volatile private var maxMessage: Int = HANDSHAKE_MAX_MESSAGE) {
    class Closed(message: String) : IOException(message)

    private val socket = Socket()
    private lateinit var input: DataInputStream
    private val random = SecureRandom()
    private val writeLock = Any()
    @Volatile private var closed = false

    /** Connects and does the HTTP upgrade. Throws [IOException] on any failure. */
    fun connect(timeoutMs: Int) {
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(host, port), timeoutMs)
        socket.soTimeout = timeoutMs
        val key = Base64.getEncoder().encodeToString(ByteArray(16).also(random::nextBytes))
        val request = "GET / HTTP/1.1\r\nHost: $host:$port\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
            "Sec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\n\r\n"
        val out = socket.getOutputStream()
        out.write(request.toByteArray(Charsets.US_ASCII))
        out.flush()
        val buffered = BufferedInputStream(socket.getInputStream())
        // read the response headers one byte at a time so that nothing after them is consumed
        val head = StringBuilder()
        while (!head.endsWith("\r\n\r\n")) {
            val b = buffered.read()
            if (b < 0) throw Closed("closed during the upgrade")
            head.append(b.toChar())
            if (head.length > 8192) throw IOException("upgrade response too large")
        }
        val lines = head.toString().split("\r\n")
        if (!lines[0].startsWith("HTTP/1.1 101")) throw IOException("not a WebSocket server")
        val expected = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII))
        )
        val accept = lines.firstOrNull { it.startsWith("sec-websocket-accept:", ignoreCase = true) }?.substringAfter(':')?.trim()
        if (accept != expected) throw IOException("bad Sec-WebSocket-Accept")
        input = DataInputStream(buffered)
    }

    /** After the handshake the peer is authenticated and may send clips up to [LARGE_MESSAGE] bytes. */
    fun allowLargeMessages() {
        maxMessage = LARGE_MESSAGE
    }

    /** How long a read may block before it throws [java.net.SocketTimeoutException]; 0 = forever. */
    fun setReadTimeout(ms: Int) {
        socket.soTimeout = ms
    }

    /** The next text message. Ping is answered, pong ignored. Throws [Closed] when the peer closes. */
    fun readText(): String {
        var message: ByteArrayOutputStream? = null
        while (true) {
            val b0 = input.read()
            if (b0 < 0) throw Closed("connection closed")
            val b1 = input.readUnsignedByte()
            val fin = b0 and 0x80 != 0
            val opcode = b0 and 0x0f
            if (b0 and 0x70 != 0) throw IOException("reserved bits set")
            var length = (b1 and 0x7f).toLong()
            if (length == 126L) length = input.readUnsignedShort().toLong()
            else if (length == 127L) length = input.readLong()
            if (length < 0 || length > maxMessage) throw IOException("frame too large")
            val mask = if (b1 and 0x80 != 0) ByteArray(4).also { input.readFully(it) } else null
            val payload = ByteArray(length.toInt())
            input.readFully(payload)
            if (mask != null) for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
            when (opcode) {
                0x1, 0x0 -> {
                    if (opcode == 0x1) message = ByteArrayOutputStream()
                    val m = message ?: throw IOException("unexpected continuation")
                    if (m.size() + payload.size > maxMessage) throw IOException("message too large")
                    m.write(payload)
                    if (fin) return m.toString(Charsets.UTF_8.name())
                }
                0x8 -> {
                    runCatching { writeFrame(0x8, payload.copyOf(minOf(payload.size, 2))) }
                    close()
                    throw Closed("closed by peer")
                }
                0x9 -> writeFrame(0xA, payload)
                0xA -> {}
                else -> throw IOException("unsupported frame type $opcode")
            }
        }
    }

    fun sendText(text: String) = writeFrame(0x1, text.toByteArray(Charsets.UTF_8))

    private fun writeFrame(opcode: Int, payload: ByteArray) {
        if (closed) throw Closed("closed")
        val header = ByteArrayOutputStream()
        header.write(0x80 or opcode)
        when {
            payload.size < 126 -> header.write(0x80 or payload.size)
            payload.size <= 0xFFFF -> {
                header.write(0x80 or 126)
                header.write(payload.size ushr 8)
                header.write(payload.size and 0xFF)
            }
            else -> {
                header.write(0x80 or 127)
                for (shift in 56 downTo 0 step 8) header.write(((payload.size.toLong() ushr shift) and 0xFF).toInt())
            }
        }
        val mask = ByteArray(4).also(random::nextBytes)
        header.write(mask)
        val masked = ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
        synchronized(writeLock) {
            val out = socket.getOutputStream()
            out.write(header.toByteArray())
            out.write(masked)
            out.flush()
        }
    }

    companion object {
        /** Until the peer has proved it holds the group key it may send only a few KiB. */
        const val HANDSHAKE_MAX_MESSAGE = 4096
        const val LARGE_MESSAGE = 2 * 1024 * 1024
    }

    fun close() {
        if (closed) return
        closed = true
        runCatching { socket.close() }
    }
}
