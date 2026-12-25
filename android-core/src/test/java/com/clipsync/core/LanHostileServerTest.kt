package com.clipsync.core

import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference

/**
 * The mDNS tag is visible to everyone on the network, so a stranger can advertise as a Mac and make the phone dial it:
 * to the phone that is an untrusted server. Whatever it sends first must not crash the app or make the phone connect.
 */
class LanHostileServerTest {
    /** Accepts one connection, completes the WebSocket upgrade, sends [firstMessage] as one text frame, then keeps the socket open. */
    private fun fakeMac(firstMessage: String): Pair<ServerSocket, Thread> {
        val server = ServerSocket(0)
        val t = Thread {
            try {
                val s = server.accept()
                val input = s.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                var key = ""
                while (true) {
                    val line = input.readLine() ?: return@Thread
                    if (line.isEmpty()) break
                    if (line.startsWith("Sec-WebSocket-Key:", ignoreCase = true)) key = line.substringAfter(':').trim()
                }
                val accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()))
                val out = s.getOutputStream()
                out.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n".toByteArray())
                val payload = firstMessage.toByteArray()
                val header = when {
                    payload.size < 126 -> byteArrayOf(0x81.toByte(), payload.size.toByte())
                    payload.size <= 0xFFFF -> byteArrayOf(0x81.toByte(), 126, (payload.size shr 8).toByte(), payload.size.toByte())
                    else -> error("test frame too large")
                }
                out.write(header + payload)
                out.flush()
                Thread.sleep(3000)
                s.close()
            } catch (e: Exception) {
                // the client hung up first: expected
            }
        }.apply { isDaemon = true; start() }
        return server to t
    }

    private fun assertSurvives(message: String) {
        val (server, _) = fakeMac(message)
        val uncaught = AtomicReference<Throwable?>()
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught.set(e) }
        val client = LanClient(ByteArray(32) { 1 }, onClip = { _, _, _, _ -> })
        try {
            client.connect("127.0.0.1", server.localPort)
            Thread.sleep(1500)
            assertEquals("no thread died with an uncaught error", null, uncaught.get())
            assertEquals("it never became a peer", 0, client.peerCount())
        } finally {
            client.stop()
            server.close()
            Thread.setDefaultUncaughtExceptionHandler(previous)
        }
    }

    @Test
    fun aHelloMadeOfThousandsOfBracketsDoesNotCrashTheApp() = assertSurvives("[".repeat(4000))

    @Test
    fun anOversizedHelloIsRefusedBeforeItIsRead() = assertSurvives("""{"type":"hello","v":1,"nonce":"${"x".repeat(9000)}","id":"evil"}""")

    @Test
    fun aHelloThatIsNotJsonIsIgnored() = assertSurvives("hello there")
}
