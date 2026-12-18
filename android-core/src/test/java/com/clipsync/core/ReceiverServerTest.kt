package com.clipsync.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeNotNull
import org.junit.Test
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Mac → phone against a real server (skipped unless CLIPSYNC_E2E_SERVER is set):
 *   CLIPSYNC_E2E_SERVER=https://clipboard.joinlab.uz ./gradlew :clipsync-core:testDebugUnitTest
 */
class ReceiverServerTest {
    private val server: String? = System.getenv("CLIPSYNC_E2E_SERVER")

    private fun call(method: String, path: String, token: String?, body: JSONObject?): Pair<Int, String> {
        val c = URL("$server$path").openConnection() as HttpURLConnection
        c.requestMethod = method
        if (token != null) c.setRequestProperty("Authorization", "Bearer $token")
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write(body.toString().toByteArray()) }
        }
        val s = if (c.responseCode >= 400) c.errorStream else c.inputStream
        return c.responseCode to (s?.readBytes()?.toString(Charsets.UTF_8) ?: "")
    }

    private fun macSend(token: String, key: ByteArray, text: String) {
        val r = call("POST", "/api/clips", token, JSONObject().put("id", UUID.randomUUID().toString())
            .put("payload", Crypto.encrypt(key, text)).put("createdAt", Instant.now().toString()))
        assertEquals(201, r.first)
    }

    @Test
    fun phoneReceivesClipsFromTheMacAndStopsWhenRevoked() {
        assumeNotNull(server)
        val user = "rcv" + UUID.randomUUID().toString().replace("-", "").take(10)
        val pass = "receiver-e2e-password"
        assertEquals(201, call("POST", "/api/auth/register", null, JSONObject().put("username", user).put("password", pass)).first)
        val mac = JSONObject(call("POST", "/api/auth/login", null,
            JSONObject().put("username", user).put("password", pass).put("deviceName", "mac").put("kind", "mac")).second).getString("token")
        val code = JSONObject(call("POST", "/api/pair/start", mac, null).second).getString("code")
        val phone = Api.claim(server!!, code, "Pixel receiver test").token
        val key = Crypto.generateKey()

        val clips = LinkedBlockingQueue<String>()
        val states = LinkedBlockingQueue<Receiver.State>()
        val receiver = Receiver(server, phone, key, 700 * 1024, { _, text -> clips.add(text) }, { states.add(it) })
        receiver.start()
        try {
            // connected
            var connected = false
            val end = System.currentTimeMillis() + 10_000
            while (!connected && System.currentTimeMillis() < end) connected = states.poll(500, TimeUnit.MILLISECONDS) == Receiver.State.Connected
            assertTrue("receiver should connect", connected)

            // live delivery, unicode survives
            val text = "Mac → telefon: salom 🚀 o'g'il\nline 2"
            macSend(mac, key, text)
            assertEquals(text, clips.poll(10, TimeUnit.SECONDS))

            // revoke the phone: the receiver must report AuthFailed instead of retrying forever
            val devices = JSONArray(call("GET", "/api/devices", mac, null).second)
            for (i in 0 until devices.length()) {
                val d = devices.getJSONObject(i)
                if (d.getString("kind") == "android") call("DELETE", "/api/devices/${d.getString("id")}", mac, null)
            }
            var failed = false
            val end2 = System.currentTimeMillis() + 20_000
            while (!failed && System.currentTimeMillis() < end2) failed = states.poll(500, TimeUnit.MILLISECONDS) == Receiver.State.AuthFailed
            assertTrue("revoked token should end in AuthFailed", failed)
        } finally {
            receiver.stop()
        }
    }
}
