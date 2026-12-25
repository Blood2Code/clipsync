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
        val client = LanClient(key, onClip = { _, payload, apply, _ -> received.add(Crypto.decrypt(key, payload) to apply) })
        try {
            client.connect("127.0.0.1", port!!)
            // the node keeps a history (other tests use it too): older catch-up clips come first and are not applied,
            // the newest fresh one is
            var first = received.poll(10, TimeUnit.SECONDS)
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (first != null && !first.second && System.nanoTime() < deadline) first = received.poll(5, TimeUnit.SECONDS)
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

    /** Pattern of tests/vectors/blob.json: plaintext[i] = (i*7+3) mod 256. */
    private fun pattern(n: Int) = ByteArray(n) { ((it * 7 + 3) % 256).toByte() }

    @Test
    fun aBigBlobTravelsBothWaysBetweenThePhoneClientAndTheAgent() {
        assumeTrue("no agent node to talk to", port != null)
        val key = hex(JSONObject(File("../tests/vectors/lan.json").readText()).getString("groupKeyHex"))
        val peers = LinkedBlockingQueue<String>()
        val client = LanClient(key, onClip = { _, _, _, peer -> peers.add(peer) })
        try {
            client.connect("127.0.0.1", port!!)
            val peer = peers.poll(10, TimeUnit.SECONDS)
            assertEquals("rust-node", peer)

            // agent -> phone: 30 MB, opened with the group key (this also proves the blob id is the right one)
            val id = "11111111-1111-1111-1111-111111111111"
            val sealed = client.fetchBlob(peer!!, id, Blob.maxBlobBytes(Blob.MAX_LAN_FILE_BYTES))
            val plain = Blob.open(key, id, sealed)
            assertEquals(30 * 1024 * 1024, plain.size)
            assertTrue("bytes identical", plain.contentEquals(pattern(plain.size)))

            // a blob the agent does not have
            try {
                client.fetchBlob(peer, "22222222-2222-2222-2222-222222222222", 100_000)
                throw AssertionError("should have been refused")
            } catch (e: java.io.IOException) {
                assertTrue(e.message, e.message!!.contains("no longer has it"))
            }
            // and one bigger than allowed
            try {
                client.fetchBlob(peer, id, 1000)
                throw AssertionError("should have been refused")
            } catch (e: java.io.IOException) {
                assertTrue(e.message, e.message!!.contains("larger than allowed"))
            }
            assertEquals("still connected", 1, client.peerCount())

            // phone -> agent: the agent fetches a 40 MB blob from us (the script checks FETCHED in its log)
            val other = "33333333-3333-3333-3333-333333333333"
            client.offerBlob(other, Blob.seal(key, other, pattern(40 * 1024 * 1024)))
            client.broadcast("android-2", Crypto.encrypt(key, "fetch-me:$other"), java.time.Instant.now().toString())
            Thread.sleep(30_000) // the debug build of the agent needs a while for 40 MB (and its node serves one thing at a time)
            assertEquals("still connected after serving", 1, client.peerCount())
        } finally {
            client.stop()
        }
    }

    @Test
    fun aClientWithAnotherGroupKeyIsRefused() {
        assumeTrue("no agent node to talk to", port != null)
        val client = LanClient(ByteArray(32) { 7 }, onClip = { _, _, _, _ -> })
        try {
            client.connect("127.0.0.1", port!!)
            Thread.sleep(1500)
            assertEquals(0, client.peerCount())
        } finally {
            client.stop()
        }
    }
}
