package com.clipsync.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeNotNull
import org.junit.Test
import java.time.Instant
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Mac -> phone against a real server (skipped unless CLIPSYNC_E2E_SERVER is set):
 *   CLIPSYNC_E2E_SERVER=https://clipboard.joinlab.uz gradle :clipsync-core:testDebugUnitTest
 */
class ReceiverServerTest {
    private val server: String? = System.getenv("CLIPSYNC_E2E_SERVER")

    private fun macSend(t: ServerTestSupport, token: String, key: ByteArray, text: String) {
        val r = t.call("POST", "/api/clips", token, JSONObject().put("id", UUID.randomUUID().toString())
            .put("payload", Crypto.encrypt(key, text)).put("createdAt", Instant.now().toString()))
        assertEquals(201, r.first)
    }

    private fun <T> LinkedBlockingQueue<T>.waitFor(seconds: Long, match: (T) -> Boolean): T? {
        val end = System.currentTimeMillis() + seconds * 1000
        while (System.currentTimeMillis() < end) {
            val v = poll(300, TimeUnit.MILLISECONDS) ?: continue
            if (match(v)) return v
        }
        return null
    }

    @Test
    fun phoneReceivesClipsFromTheMacAndStopsWhenRevoked() {
        assumeNotNull(server)
        val server = server!!
        val t = ServerTestSupport(server)
        val acc = t.register("rcv")
        val mac = acc.first
        val phone = Session.signIn(server, acc.username, acc.password, "Pixel receiver")

        val clips = LinkedBlockingQueue<String>()
        val states = LinkedBlockingQueue<Receiver.State>()
        val receiver = Receiver(server, phone.token, phone.groupKey, phone.accountKey, 700 * 1024, { _, text -> clips.add(text) }, { states.add(it) })
        receiver.start()
        try {
            assertTrue("receiver should connect", states.waitFor(10) { it == Receiver.State.Connected } != null)

            val text = "Mac → telefon: salom 🚀 o'g'il\nline 2"
            macSend(t, mac.token, mac.groupKey, text)
            assertEquals(text, clips.poll(10, TimeUnit.SECONDS))

            // revoke the phone: the receiver must report AuthFailed instead of retrying forever
            t.call("DELETE", "/api/devices/${t.deviceIdByName(mac.token, "Pixel receiver")}", mac.token, null)
            assertTrue("revoked token should end in AuthFailed", states.waitFor(20) { it == Receiver.State.AuthFailed } != null)
        } finally {
            receiver.stop()
        }
    }

    @Test
    fun receiverFollowsThePhoneIntoAnotherGroup() {
        assumeNotNull(server)
        val server = server!!
        val t = ServerTestSupport(server)
        val acc = t.register("grp")
        val mac = acc.first
        val phone = Session.signIn(server, acc.username, acc.password, "Pixel group")

        val states = LinkedBlockingQueue<Receiver.State>()
        val receiver = Receiver(server, phone.token, phone.groupKey, phone.accountKey, 700 * 1024, { _, _ -> }, { states.add(it) })
        receiver.start()
        try {
            assertTrue(states.waitFor(10) { it == Receiver.State.Connected } != null)
            val (workId, workKey) = t.newGroup(mac.token, mac.accountKey, "Work")
            t.moveDevice(mac.token, t.deviceIdByName(mac.token, "Pixel group"), workId)

            val changed = states.waitFor(10) { it is Receiver.State.KeyChanged } as? Receiver.State.KeyChanged
            assertTrue("the receiver should report the new group", changed != null)
            assertEquals(workId, changed!!.groupId)
            assertEquals("Work", changed.groupName)
            assertTrue(workKey.contentEquals(changed.key))
        } finally {
            receiver.stop()
        }
    }
}
