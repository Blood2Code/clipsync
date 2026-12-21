package com.clipsync.sdk

import com.clipsync.core.Account
import com.clipsync.core.Blob
import com.clipsync.core.Crypto
import com.clipsync.core.FileNames
import com.clipsync.core.PairingUri
import com.clipsync.core.UrlRules
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.WebSocket
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletionStage
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** An error from the server or from a check made before calling it. [status] is the HTTP status (0 if the network failed). */
class ClipSyncException(message: String, val status: Int = 0, val code: String = "") : Exception(message) {
    /** The token is no longer valid (device removed or signed out): sign in again. */
    val unauthorized: Boolean get() = status == 401
}

/** What to store to stay signed in. It holds secrets (token and keys): keep it in a keystore, never in logs. */
data class Session(
    val server: String, val token: String, val deviceId: String, val groupId: String,
    /** base64url, 32 bytes */ val accountKey: String,
    /** base64url, 32 bytes */ val groupKey: String,
) {
    override fun toString() = "Session(server=$server, deviceId=$deviceId)" // never print secrets by accident
}

sealed interface Content {
    data class Text(val text: String) : Content
    data class Image(val meta: Blob.ImageMeta) : Content
    data class File(val meta: Blob.FileMeta) : Content
}

class Clip(val id: String, val createdAt: Instant, val deviceId: String?, val content: Content)

enum class ConnectionState { CONNECTING, LIVE, RECONNECTING, CLOSED }

interface ClipListener {
    fun onClip(clip: Clip)
    fun onDeleted(clipId: String) {}
    fun onState(state: ConnectionState) {}
    /** A payload that could not be decrypted or understood (wrong key, tampered data). It is skipped. */
    fun onError(error: Throwable) {}
}

fun interface Subscription : AutoCloseable { override fun close() }

/**
 * ClipSync for the JVM and Android. Blocking calls: on Android run them off the main thread.
 * Everything that touches a key happens here; the server only sees ciphertext.
 */
class ClipSync private constructor(s: Session, private val http: HttpClient) {
    val server: String = UrlRules.normalize(s.server)
    val deviceId: String = s.deviceId
    @Volatile private var token: String = s.token
    @Volatile private var groupId: String = s.groupId
    private val accountKey: ByteArray = Crypto.keyFromBase64Url(s.accountKey)
    @Volatile private var groupKey: ByteArray = Crypto.keyFromBase64Url(s.groupKey)

    /** Everything needed to come back later. Contains secrets. */
    fun toSession() = Session(server, token, deviceId, groupId, b64(accountKey), b64(groupKey))

    // ---- sending ----

    /** Encrypts and sends text (up to 512 KiB). Returns the clip id. */
    fun sendText(text: String): String {
        if (text.isEmpty()) throw ClipSyncException("There is nothing to send")
        if (text.toByteArray().size > 512 * 1024) throw ClipSyncException("The text is too large (limit 512 KiB)")
        return postClip(text)
    }

    /** Encrypts and sends a file or image (up to 25 MB). Returns the id of the clip that announces it. */
    fun sendFile(data: ByteArray, name: String, mime: String = "application/octet-stream"): String {
        if (data.size > Blob.MAX_FILE_BYTES) throw ClipSyncException("Files up to 25 MB can be sent")
        val blobId = UUID.randomUUID().toString()
        val sealed = Blob.seal(groupKey, blobId, data)
        val res = try {
            http.send(request("/api/blobs/$blobId").header("Content-Type", "application/octet-stream")
                .PUT(HttpRequest.BodyPublishers.ofByteArray(sealed)).build(), HttpResponse.BodyHandlers.ofByteArray())
        } catch (e: IOException) { throw unreachable(e) }
        if (res.statusCode() !in 200..299) throw failure(res.statusCode(), res.body())
        return postClip(Blob.encodeFileMeta(Blob.FileMeta(blobId, name, mime, data.size.toLong())))
    }

    private fun postClip(text: String): String {
        val id = UUID.randomUUID().toString()
        call("POST", "/api/clips", JSONObject().put("id", id).put("payload", Crypto.encrypt(groupKey, text))
            .put("createdAt", Instant.now().toString()).put("groupId", groupId))
        return id
    }

    // ---- reading ----

    /** The newest clips of this device's group, newest first. Clips that cannot be decrypted are left out. */
    fun recent(limit: Int = 50): List<Clip> {
        val arr = JSONArray(call("GET", "/api/clips?limit=${limit.coerceIn(1, 200)}", null).second)
        return (0 until arr.length()).mapNotNull { runCatching { open(arr.getJSONObject(it)) }.getOrNull() }
    }

    /** Downloads and decrypts the bytes of an image or file clip. */
    fun download(clip: Clip): ByteArray {
        val blobId = when (val c = clip.content) {
            is Content.File -> c.meta.blob
            is Content.Image -> c.meta.blob
            is Content.Text -> throw ClipSyncException("Text clips have no file to download")
        }
        // never trust the server with memory: stop reading past the largest blob a clip can announce
        val limit = Blob.maxBlobBytes(Blob.MAX_FILE_BYTES) + 1024
        val res = try {
            http.send(request("/api/blobs/$blobId").GET().build(), HttpResponse.BodyHandlers.ofInputStream())
        } catch (e: IOException) { throw unreachable(e) }
        val body = res.body().use { s ->
            val declared = res.headers().firstValueAsLong("content-length").orElse(-1)
            if (declared > limit) throw ClipSyncException("The file is larger than expected")
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(65536)
            while (true) {
                val n = try { s.read(buf) } catch (e: IOException) { throw unreachable(e) }
                if (n < 0) break
                if (out.size() + n > limit) throw ClipSyncException("The file is larger than expected")
                out.write(buf, 0, n)
            }
            out.toByteArray()
        }
        if (res.statusCode() == 404) throw ClipSyncException("The file expired and was removed from the server", 404)
        if (res.statusCode() != 200) throw failure(res.statusCode(), body)
        return try { Blob.open(groupKey, blobId, body) } catch (e: Blob.BlobException) { throw ClipSyncException(e.message ?: "damaged file") }
    }

    /** Live clips from the other devices of the group. Reconnects by itself; close the result to stop. */
    fun subscribe(listener: ClipListener): Subscription {
        val closed = AtomicBoolean(false)
        val scheduler = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "clipsync-ws").apply { isDaemon = true } }
        var retry = 0
        var socket: WebSocket? = null

        fun connect() {
            if (closed.get()) return
            listener.onState(if (retry == 0) ConnectionState.CONNECTING else ConnectionState.RECONNECTING)
            val buffer = StringBuilder()
            val ws = object : WebSocket.Listener {
                override fun onOpen(ws: WebSocket) {
                    ws.sendText(JSONObject().put("type", "auth").put("token", token).toString(), true)
                    ws.request(1)
                }
                override fun onText(ws: WebSocket, data: CharSequence, last: Boolean): CompletionStage<*>? {
                    buffer.append(data)
                    if (last) { val text = buffer.toString(); buffer.setLength(0); handle(ws, text, listener) { retry = 0 } }
                    ws.request(1)
                    return null
                }
                private fun gone() {
                    if (closed.get()) return
                    listener.onState(ConnectionState.RECONNECTING)
                    scheduler.schedule({ connect() }, minOf(30_000L, 1000L shl minOf(retry++, 5)), TimeUnit.MILLISECONDS)
                }
                override fun onClose(ws: WebSocket, statusCode: Int, reason: String): CompletionStage<*>? { gone(); return null }
                override fun onError(ws: WebSocket, error: Throwable) { gone() }
            }
            http.newWebSocketBuilder().buildAsync(URI.create(server.replaceFirst("http", "ws") + "/ws"), ws)
                .whenComplete { s, err -> if (err != null) { if (!closed.get()) { listener.onState(ConnectionState.RECONNECTING); scheduler.schedule({ connect() }, minOf(30_000L, 1000L shl minOf(retry++, 5)), TimeUnit.MILLISECONDS) } } else socket = s }
        }
        scheduler.scheduleAtFixedRate({ socket?.sendText("{\"type\":\"ping\"}", true) }, 25, 25, TimeUnit.SECONDS)
        connect()
        return Subscription {
            closed.set(true)
            socket?.sendClose(WebSocket.NORMAL_CLOSURE, "bye")
            scheduler.shutdownNow()
            listener.onState(ConnectionState.CLOSED)
        }
    }

    private fun handle(ws: WebSocket, text: String, l: ClipListener, ready: () -> Unit) {
        val msg = runCatching { JSONObject(text) }.getOrNull() ?: return
        when (msg.optString("type")) {
            "ready" -> { ready(); l.onState(ConnectionState.LIVE) }
            "clip" -> try { l.onClip(open(msg.getJSONObject("clip"))) } catch (e: Exception) { l.onError(e) }
            "deleted" -> l.onDeleted(msg.optString("id"))
            "group_changed" -> try { refreshGroup() } catch (e: Exception) { l.onError(e) }
        }
    }

    // ---- account ----

    /** A single-use link (valid 5 minutes) that signs another device into this account. It carries the account key: treat it as a secret. */
    fun createPairingUri(): String {
        val code = JSONObject(call("POST", "/api/pair/start", null).second).getString("code")
        fun enc(s: String) = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
        return "clipsync://pair?s=${enc(server)}&c=${enc(code)}&k=${b64(accountKey)}"
    }

    /** Fetches the key of the group this device is in now (it can be moved from the web page). */
    fun refreshGroup() {
        val me = JSONObject(call("GET", "/api/me", null).second)
        val g = me.getJSONObject("group")
        groupKey = Account.unwrapKey(accountKey, g.getString("wrappedKey"))
        groupId = g.getString("id")
    }

    /** Removes this device from the account. The session is no longer valid. */
    fun signOut() { call("DELETE", "/api/devices/$deviceId", null) }

    // ---- internals ----

    private fun open(o: JSONObject): Clip {
        val text = Crypto.decrypt(groupKey, o.getString("payload"))
        val file = Blob.parseFileMeta(text)
        val image = if (file == null) Blob.parseImageMeta(text) else null
        val content = when { file != null -> Content.File(file); image != null -> Content.Image(image); else -> Content.Text(text) }
        return Clip(o.getString("id"), Instant.parse(o.getString("createdAt")), o.optString("deviceId").ifEmpty { null }, content)
    }

    private fun request(path: String) = HttpRequest.newBuilder(URI.create(server + path))
        .timeout(Duration.ofSeconds(60)).header("Authorization", "Bearer $token")

    private fun call(method: String, path: String, body: JSONObject?) = call(http, server, method, path, token, body)

    companion object {
        /** The server knows mac|android|web|windows|linux|other; a new integration is "other". */
        private const val KIND = "other"

        private fun newClient() = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()

        /** The file name of a file clip made safe to save under: never use the sender's name as it is. */
        fun safeFileName(clip: Clip): String = (clip.content as? Content.File)?.let { FileNames.safe(it.meta.name) } ?: ""

        /** Signs in with username and password (the password makes the keys here and is never sent). Takes a second or two. */
        fun signIn(server: String, username: String, password: String, deviceName: String): ClipSync {
            val url = UrlRules.normalize(server)
            val http = newClient()
            val pre = JSONObject(call(http, url, "GET", "/api/auth/prelogin?username=${URLEncoder.encode(username, "UTF-8")}", null, null).second)
            val derived = try {
                Account.derive(password, pre.getString("salt"), Account.Kdf(pre.getInt("memoryKiB"), pre.getInt("iterations"), pre.getInt("parallelism")))
            } catch (e: IllegalArgumentException) { throw ClipSyncException(e.message ?: "Could not hash the password") }
            val login = JSONObject(call(http, url, "POST", "/api/auth/login", null, JSONObject()
                .put("username", username).put("authKey", derived.authKey).put("deviceName", deviceName).put("kind", KIND)).second)
            return fromToken(http, url, login.getString("token"), login.getString("deviceId"), derived.kek, null)
        }

        /** Creates an account and signs in as its first device. Use a long password (12+): it is the encryption key. */
        fun register(server: String, username: String, password: String, deviceName: String, groupName: String = "Default"): ClipSync {
            val url = UrlRules.normalize(server)
            val http = newClient()
            val salt = Base64.getUrlEncoder().withoutPadding().encodeToString(Crypto.generateKey().copyOf(16))
            val derived = Account.derive(password, salt)
            val accountKey = Crypto.generateKey()
            val groupKey = Crypto.generateKey()
            val res = JSONObject(call(http, url, "POST", "/api/auth/register", null, JSONObject()
                .put("username", username).put("salt", salt).put("authKey", derived.authKey).put("groupName", groupName)
                .put("wrappedAccountKey", Account.wrapKey(derived.kek, accountKey))
                .put("wrappedGroupKey", Account.wrapKey(accountKey, groupKey))
                .put("deviceName", deviceName).put("kind", KIND)).second)
            return ClipSync(Session(url, res.getString("token"), res.getString("deviceId"), res.getString("groupId"), b64(accountKey), b64(groupKey)), http)
        }

        /** Joins an existing account with a pairing link ("clipsync://pair?s=…&c=…&k=…"). No password is typed. Single use, 5 minutes. */
        fun pair(uri: String, deviceName: String): ClipSync {
            val link = try { PairingUri.parse(uri) } catch (e: IllegalArgumentException) { throw ClipSyncException(e.message ?: "Invalid pairing link") }
            val http = newClient()
            val claim = JSONObject(call(http, link.serverUrl, "POST", "/api/pair/claim", null, JSONObject()
                .put("code", link.code).put("deviceName", deviceName).put("kind", KIND)).second)
            return fromToken(http, link.serverUrl, claim.getString("token"), claim.getString("deviceId"), null, link.key)
        }

        /** Continues a stored session. Call [refreshGroup] afterwards if the device may have been moved to another group. */
        fun fromSession(session: Session) = ClipSync(session, newClient())

        private fun fromToken(http: HttpClient, server: String, token: String, deviceId: String, kek: ByteArray?, accountKeyIn: ByteArray?): ClipSync {
            val me = JSONObject(call(http, server, "GET", "/api/me", token, null).second)
            val g = me.getJSONObject("group")
            try {
                val accountKey = accountKeyIn ?: Account.unwrapKey(kek!!, me.getString("wrappedAccountKey"))
                val groupKey = Account.unwrapKey(accountKey, g.getString("wrappedKey"))
                return ClipSync(Session(server, token, deviceId, g.getString("id"), b64(accountKey), b64(groupKey)), http)
            } catch (e: Crypto.CryptoException) {
                throw ClipSyncException("Could not unlock the keys: wrong password or a pairing link from another account")
            }
        }

        private fun b64(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

        private fun unreachable(e: IOException) = ClipSyncException("Cannot reach the server: ${e.message ?: "network error"}")

        private fun failure(status: Int, body: ByteArray): ClipSyncException {
            val j = runCatching { JSONObject(String(body, Charsets.UTF_8)) }.getOrNull()
            return ClipSyncException(j?.optString("message")?.takeIf { it.isNotEmpty() } ?: "The server answered HTTP $status", status, j?.optString("error").orEmpty())
        }

        private fun call(http: HttpClient, server: String, method: String, path: String, token: String?, body: JSONObject?): Pair<Int, String> {
            val b = HttpRequest.newBuilder(URI.create(server + path)).timeout(Duration.ofSeconds(30)).header("Accept", "application/json")
            if (token != null) b.header("Authorization", "Bearer $token")
            if (body != null) b.header("Content-Type", "application/json")
            b.method(method, if (body != null) HttpRequest.BodyPublishers.ofString(body.toString()) else HttpRequest.BodyPublishers.noBody())
            val res = try { http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray()) } catch (e: IOException) { throw unreachable(e) }
            if (res.statusCode() !in 200..299) throw failure(res.statusCode(), res.body())
            return res.statusCode() to String(res.body(), Charsets.UTF_8)
        }
    }
}
