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

/**
 * Talks to a real ClipSync server. Skipped unless CLIPSYNC_E2E_SERVER is set (registration must be enabled):
 *   CLIPSYNC_E2E_SERVER=https://clipboard.joinlab.uz ./gradlew testDebugUnitTest
 */
class ApiServerTest {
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
        val stream = if (c.responseCode >= 400) c.errorStream else c.inputStream
        return c.responseCode to (stream?.readBytes()?.toString(Charsets.UTF_8) ?: "")
    }

    @Test
    fun pairSendAndReceiveEncryptedClip() {
        assumeNotNull(server)
        val user = "and" + UUID.randomUUID().toString().replace("-", "").take(10)
        val pass = "android-e2e-password"
        assertEquals(201, call("POST", "/api/auth/register", null, JSONObject().put("username", user).put("password", pass)).first)
        val macToken = JSONObject(call("POST", "/api/auth/login", null,
            JSONObject().put("username", user).put("password", pass).put("deviceName", "mac").put("kind", "mac")).second).getString("token")

        // Mac side: one-time code + key, exactly what the QR carries
        val code = JSONObject(call("POST", "/api/pair/start", macToken, null).second).getString("code")
        val key = Crypto.generateKey()
        val qr = "clipsync://pair?s=${java.net.URLEncoder.encode(server, "UTF-8")}&c=$code&k=${java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(key)}"
        val pairing = PairingUri.parse(qr)

        // phone side
        val phoneToken = Api.claim(pairing.serverUrl, pairing.code, "Pixel test").token
        assertTrue(Api.checkAuth(server!!, phoneToken).getOrThrow())
        val id = UUID.randomUUID().toString()
        val text = "Salom Mac! o'g'il 日本語 🚀"
        val r = Api.postClip(server, phoneToken, id, Crypto.encrypt(pairing.key, text), Instant.now().toString())
        assertEquals(Api.ClipResult.Sent, r)
        assertEquals(Api.ClipResult.Duplicate, Api.postClip(server, phoneToken, id, Crypto.encrypt(key, text), Instant.now().toString()))

        // the Mac reads it back and decrypts with the key from the QR
        val clips = JSONArray(call("GET", "/api/clips", macToken, null).second)
        assertEquals(1, clips.length())
        assertEquals(text, Crypto.decrypt(key, clips.getJSONObject(0).getString("payload")))

        // one-time code cannot be reused
        val reuse = runCatching { Api.claim(server!!, code, "again") }
        assertTrue(reuse.isFailure)

        // oversized clip -> permanent rejection with the server's message
        val huge = Api.postClip(server, phoneToken, UUID.randomUUID().toString(), "A".repeat(1_100_000), Instant.now().toString())
        assertTrue(huge.toString(), huge is Api.ClipResult.Rejected)

        // revoked device -> Unauthorized
        val devices = JSONArray(call("GET", "/api/devices", macToken, null).second)
        for (i in 0 until devices.length()) {
            val d = devices.getJSONObject(i)
            if (d.getString("kind") == "android") call("DELETE", "/api/devices/${d.getString("id")}", macToken, null)
        }
        assertEquals(Api.ClipResult.Unauthorized, Api.postClip(server, phoneToken, UUID.randomUUID().toString(), Crypto.encrypt(key, "x"), Instant.now().toString()))
    }
}
