package com.clipsync.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Talks to the real Mac agent code. Skipped unless CLIPSYNC_LAN_NODE_PORT is set; scripts/lan-interop.sh runs it:
 *   cargo run --example lan_node -- <key hex>   (in agent/)   then   CLIPSYNC_LAN_NODE_PORT=<port> gradle :clipsync-core:testDebugUnitTest --tests '*LanInteropTest'
 */
class LanInteropTest {
    private val port = System.getenv("CLIPSYNC_LAN_NODE_PORT")?.toIntOrNull()
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    @Test
    fun aPhoneClientAndTheAgentExchangeClipsOverTheNetwork() {
        assumeTrue("no agent node to talk to", port != null)
        val key = hex(JSONObject(File("../tests/vectors/lan.json").readText()).getString("groupKeyHex"))
        val received = LinkedBlockingQueue<Pair<String, Boolean>>()
        val client = LanClient(key, onClip = { _, payload, apply -> received.add(Crypto.decrypt(key, payload) to apply) })
        try {
            client.connect("127.0.0.1", port!!)
            val first = received.poll(10, TimeUnit.SECONDS)
            assertTrue("a clip from the agent arrives", first != null && first.first.startsWith("from the agent #"))
            assertEquals("fresh, so it may be applied", true, first!!.second)
            assertEquals(1, client.peerCount())

            // and the other way: the agent prints GOT for it (checked by the script that started the node)
            val now = java.time.Instant.now().toString()
            client.broadcast("android-1", Crypto.encrypt(key, "hello from the phone client"), now)
            Thread.sleep(1500)
            assertEquals("still connected after sending", 1, client.peerCount())
        } finally {
            client.stop()
        }
    }

    @Test
    fun aClientWithAnotherGroupKeyIsRefused() {
        assumeTrue("no agent node to talk to", port != null)
        val client = LanClient(ByteArray(32) { 7 }, onClip = { _, _, _ -> })
        try {
            client.connect("127.0.0.1", port!!)
            Thread.sleep(1500)
            assertEquals(0, client.peerCount())
        } finally {
            client.stop()
        }
    }
}
