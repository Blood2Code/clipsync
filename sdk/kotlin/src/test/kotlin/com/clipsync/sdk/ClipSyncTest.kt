package com.clipsync.sdk

import com.clipsync.core.Account
import com.clipsync.core.Blob
import com.clipsync.core.Crypto
import com.clipsync.core.FileNames
import org.json.JSONObject
import java.io.File
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

private fun vec(name: String) = JSONObject(File("../../tests/vectors/$name.json").readText())

/** The SDK's crypto is the Android app's: it must reproduce every shared vector. */
class VectorTest {
    @Test fun crypto() {
        val v = vec("crypto")
        val key = Crypto.keyFromBase64Url(v.getString("keyBase64Url"))
        val arr = v.getJSONArray("vectors")
        for (i in 0 until arr.length()) assertEquals(arr.getJSONObject(i).getString("plaintext"), Crypto.decrypt(key, arr.getJSONObject(i).getString("payload")))
    }

    @Test fun account() {
        val v = vec("account")
        val k = v.getJSONObject("kdf")
        val arr = v.getJSONArray("vectors")
        for (i in 0 until arr.length()) {
            val c = arr.getJSONObject(i)
            val d = Account.derive(c.getString("password"), v.getString("saltBase64Url"), Account.Kdf(k.getInt("memoryKiB"), k.getInt("iterations"), k.getInt("parallelism")))
            assertEquals(c.getString("authKey"), d.authKey)
            assertEquals(32, Account.unwrapKey(d.kek, c.getString("wrappedAccountKey")).size)
        }
    }

    @Test fun fileNames() {
        val arr = vec("filename").getJSONArray("vectors")
        for (i in 0 until arr.length()) assertEquals(arr.getJSONObject(i).getString("expected"), FileNames.safe(arr.getJSONObject(i).getString("input")))
    }

    @Test fun rejectsBadServersAndLinks() {
        assertFailsWith<IllegalArgumentException> { com.clipsync.core.UrlRules.normalize("http://example.com") }
        assertFailsWith<ClipSyncException> { ClipSync.pair("https://evil.example/pair", "x") }
    }
}

/** Against a real local server; skipped unless CLIPSYNC_E2E_SERVER is set. Never point it at production. */
class E2eTest {
    private val server = System.getenv("CLIPSYNC_E2E_SERVER")

    private fun until(ms: Long = 8000, cond: () -> Boolean) {
        val t = System.currentTimeMillis()
        while (!cond()) { check(System.currentTimeMillis() - t < ms) { "timeout" }; Thread.sleep(50) }
    }

    @Test fun fullFlow() {
        if (server == null) return
        val user = "kt" + UUID.randomUUID().toString().replace("-", "").take(10)
        val pass = "a long kotlin sdk password 1"
        val a = ClipSync.register(server, user, pass, "Kotlin A")
        val b = ClipSync.signIn(server, user, pass, "Kotlin B")

        val got = CopyOnWriteArrayList<Clip>()
        val states = CopyOnWriteArrayList<ConnectionState>()
        val sub = b.subscribe(object : ClipListener {
            override fun onClip(clip: Clip) { got.add(clip) }
            override fun onState(state: ConnectionState) { states.add(state) }
        })
        until { ConnectionState.LIVE in states }

        a.sendText("hello from kotlin")
        until { got.size == 1 }
        assertEquals("hello from kotlin", (got[0].content as Content.Text).text)

        val bytes = ByteArray(70_000) { ((it * 31) % 256).toByte() }
        a.sendFile(bytes, "../../evil.sh", "application/x-sh")
        until { got.size == 2 }
        assertEquals("_.._evil.sh.download", ClipSync.safeFileName(got[1]))
        assertContentEquals(bytes, b.download(got[1]))
        assertEquals(2, b.recent(10).size)
        sub.close()

        val c = ClipSync.pair(a.createPairingUri(), "Kotlin C")
        assertEquals(2, c.recent(10).size)
        assertFailsWith<ClipSyncException> { ClipSync.pair(a.createPairingUri().also { ClipSync.pair(it, "once") }, "twice") }

        val again = ClipSync.fromSession(c.toSession())
        again.sendText("restored")
        assertEquals("restored", (a.recent(1)[0].content as Content.Text).text)

        assertFailsWith<ClipSyncException> { ClipSync.signIn(server, user, "wrong wrong wrong 1234", "X") }
        c.signOut()
        assertTrue(assertFailsWith<ClipSyncException> { c.recent(1) }.unauthorized)
    }
}
