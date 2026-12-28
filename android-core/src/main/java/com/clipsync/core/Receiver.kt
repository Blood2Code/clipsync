package com.clipsync.core

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Mac → phone: keeps a WebSocket to the server, decrypts incoming clips and hands the text to [onClip].
 * Reconnects with backoff; after a *re*connect it also fetches the newest clip it has not seen yet.
 * Protocol: first frame {"type":"auth","token":...}, server answers {"type":"ready"}, then {"type":"clip",...}.
 */
class Receiver(
    private val serverUrl: String,
    private val token: String,
    private val key: ByteArray,
    private val accountKey: ByteArray,
    private val maxBytes: Int,
    private val onClip: (id: String, text: String) -> Unit,
    private val onState: (State) -> Unit,
    /** An image clip: called with the decrypted, checked image bytes (off the main thread). */
    private val onImage: (id: String, meta: Blob.ImageMeta, bytes: ByteArray) -> Unit = { _, _, _ -> },
    /** A file clip: called with the decrypted bytes and the announced (untrusted) meta (off the main thread). */
    private val onFile: (id: String, meta: Blob.FileMeta, bytes: ByteArray) -> Unit = { _, _, _ -> },
) {
    sealed interface State {
        data object Connecting : State
        data object Connected : State
        data class Reconnecting(val reason: String) : State
        /** The server rejected the token: stop, the user has to pair again. */
        data object AuthFailed : State
        data class Notice(val message: String) : State
        /** Direct-only mode: the server answered the account check (this device is still allowed). */
        data object Verified : State
        /** Direct-only mode: the account check could not reach the server. */
        data object CheckFailed : State
        /** The device was moved to another group: the owner stores the new key and starts a new receiver. */
        class KeyChanged(val key: ByteArray, val groupId: String, val groupName: String) : State
    }

    private val http = OkHttpClient.Builder()
        .pingInterval(25, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()
    private val scheduler = Executors.newSingleThreadScheduledExecutor()
    private val seen = LinkedHashSet<String>()
    private var socket: WebSocket? = null
    private var pending: ScheduledFuture<*>? = null
    private var attempt = 0
    private var everConnected = false
    private var stopped = true
    /** Direct-only mode: never connects to the server and never asks it for anything. */
    @Volatile private var directOnly = false

    @Synchronized
    fun start() {
        if (!stopped) return
        stopped = false
        attempt = 0
        connect()
    }

    /**
     * Direct-only mode ("sync directly on this network"): the receiver accepts clips from [deliverFromLan] but opens no
     * connection to the server, now or on a network change, and fetches blobs only from the device that sent them.
     */
    @Synchronized
    fun startDirectOnly() {
        if (!stopped) return
        stopped = false
        directOnly = true
        // the one thing it still asks the server (no clip data): is this device still allowed and still in the same
        // group? At start, then hourly; [reconnectNow] repeats it when the network comes back. A rejected token ends the
        // session (State.AuthFailed) and a new group key replaces the key (State.KeyChanged), as in normal mode.
        scheduleCheck(0)
    }

    /** The next account check: an hour after one that got an answer, a minute after one that could not reach the server. */
    private var nextCheck: ScheduledFuture<*>? = null

    @Synchronized
    private fun scheduleCheck(delaySeconds: Long) {
        if (stopped) return
        nextCheck?.cancel(false)
        nextCheck = scheduler.schedule({ checkAccount() }, delaySeconds, TimeUnit.SECONDS)
    }

    private fun checkAccount() {
        if (stopped) return
        answered = false
        runCatching { verifyGroup() }
        // a rejection or a new key ended this receiver (or replaced it): [scheduleCheck] then does nothing
        if (!answered) onState(State.CheckFailed)
        scheduleCheck(if (answered) 3600 else 60)
    }

    /** Set by [verifyGroup]: the server answered (whatever the answer was). */
    @Volatile private var answered = false

    @Synchronized
    fun stop() {
        stopped = true
        pending?.cancel(false)
        socket?.close(1000, "bye")
        socket = null
        scheduler.shutdownNow()
        http.dispatcher.executorService.shutdown()
    }

    /** Called when the network comes back: reconnect now instead of waiting for the backoff timer. */
    @Synchronized
    fun reconnectNow() {
        if (stopped) return
        if (directOnly) {
            scheduleCheck(0)
            return
        }
        pending?.cancel(false)
        socket?.cancel()
        socket = null
        attempt = 0
        scheduler.execute { connect() }
    }

    @Synchronized
    private fun connect() {
        if (stopped) return
        onState(State.Connecting)
        val wsUrl = serverUrl.trimEnd('/').replaceFirst("https://", "wss://").replaceFirst("http://", "ws://") + "/ws"
        socket = http.newWebSocket(Request.Builder().url(wsUrl).build(), Listener())
    }

    private fun scheduleReconnect(reason: String) {
        synchronized(this) {
            if (stopped) return
            onState(State.Reconnecting(reason))
            val delay = minOf(30L, 1L shl minOf(attempt, 5))
            attempt++
            pending = scheduler.schedule({ connect() }, delay, TimeUnit.SECONDS)
        }
    }

    /** A clip that came straight from a device on this network ([LanClient]): same checks and callbacks as one from the server. */
    fun deliverFromLan(id: String, payload: String, apply: Boolean, peer: String) {
        if (!stopped) handle(id, payload, apply, peer)
    }

    /** Set while the same-network client runs: fetches a sealed blob straight from a device on this network. */
    @Volatile var lanFetch: ((peer: String, blobId: String, maxSealed: Long) -> ByteArray)? = null

    private fun handle(id: String, payload: String, apply: Boolean, peer: String? = null) {
        synchronized(seen) {
            if (!seen.add(id)) return
            if (seen.size > 200) seen.remove(seen.first())
        }
        if (payload.length > maxBytes * 2) {
            onState(State.Notice("A clip from the Mac was skipped: it is larger than your limit"))
            return
        }
        val text = try {
            Crypto.decrypt(key, payload)
        } catch (e: Crypto.CryptoException) {
            onState(State.Notice("A clip could not be decrypted. Is this phone paired with the same key?"))
            return
        }
        if (text.toByteArray(Charsets.UTF_8).size > maxBytes) {
            onState(State.Notice("A clip from the Mac was skipped: it is larger than your limit"))
            return
        }
        val image = Blob.parseImageMeta(text)
        if (image != null) {
            if (apply) scheduler.execute { fetchImage(id, image, peer) }
            return
        }
        val file = Blob.parseFileMeta(text)
        if (file != null) {
            if (apply) scheduler.execute { fetchFile(id, file, peer) }
            return
        }
        if (apply) onClip(id, text)
    }

    /**
     * The sealed bytes of a blob: from the device that sent the clip if it is on this network, else from the server.
     * A blob over [serverLimit] exists only on the sending device.
     */
    private fun sealedBlob(blobId: String, size: Long, peer: String?, serverLimit: Long): ByteArray {
        var why = "it was not sent from this network"
        val lan = lanFetch
        if (peer != null && lan != null) {
            try {
                return lan(peer, blobId, Blob.maxBlobBytes(size))
            } catch (e: java.io.IOException) {
                why = e.message ?: "no answer"
            }
        }
        if (directOnly) throw Api.ApiException("It could not be fetched from the device on this network ($why); direct-only mode never asks the server")
        if (size > serverLimit) throw Api.ApiException("It is over ${serverLimit / 1048576} MB, so it can only come straight from the other device on the same network ($why)")
        return Api.getBlob(serverUrl, token, blobId, Blob.maxBlobBytes(size))
    }

    private fun fetchFile(id: String, meta: Blob.FileMeta, peer: String?) {
        try {
            val blob = sealedBlob(meta.blob, meta.size, peer, Blob.MAX_FILE_BYTES)
            val bytes = Blob.open(key, meta.blob, blob)
            if (bytes.size.toLong() != meta.size) throw Blob.BlobException("size mismatch")
            onFile(id, meta, bytes)
        } catch (e: Api.ApiException) {
            if (e.message == "unauthorized") onState(State.AuthFailed) else onState(State.Notice(e.message ?: "Could not receive a file"))
        } catch (e: Blob.BlobException) {
            onState(State.Notice("A file from another device could not be verified"))
        }
    }

    /** Download, authenticate (the blob id is bound into the encryption) and sanity-check, then hand over the bytes. */
    private fun fetchImage(id: String, meta: Blob.ImageMeta, peer: String?) {
        try {
            val blob = sealedBlob(meta.blob, meta.size, peer, Blob.MAX_IMAGE_BYTES)
            val bytes = Blob.open(key, meta.blob, blob)
            Images.check(bytes, meta)
            onImage(id, meta, bytes)
        } catch (e: Api.ApiException) {
            if (e.message == "unauthorized") onState(State.AuthFailed) else onState(State.Notice(e.message ?: "Could not receive an image"))
        } catch (e: Blob.BlobException) {
            onState(State.Notice("An image from another device could not be verified"))
        } catch (e: Images.ImageException) {
            onState(State.Notice(e.message ?: "An image was refused"))
        }
    }

    private inner class Listener : WebSocketListener() {
        private var ready = false

        override fun onOpen(webSocket: WebSocket, response: Response) {
            webSocket.send(JSONObject().put("type", "auth").put("token", token).toString())
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            val msg = runCatching { JSONObject(text) }.getOrNull() ?: return
            when (msg.optString("type")) {
                "ready" -> {
                    ready = true
                    val reconnect = everConnected
                    everConnected = true
                    synchronized(this@Receiver) { attempt = 0 }
                    onState(State.Connected)
                    // moved to another group while offline? then nothing below can be decrypted with this key
                    scheduler.execute { if (!verifyGroup() && reconnect) catchUp() }
                }
                "clip" -> msg.optJSONObject("clip")?.let { handle(it.getString("id"), it.getString("payload"), true) }
                "group_changed" -> scheduler.execute { verifyGroup() }
            }
        }

        /** The server started the close handshake (it does so with 1008 for unknown tokens): answer it and react now. */
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(code, null)
            closed(code, "closed by server")
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = closed(code, "closed")
        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = closed(-1, t.message ?: "network error")

        private var handled = false

        private fun closed(code: Int, why: String) {
            synchronized(this) { if (handled) return; handled = true }
            if (!ready && code == 1008) {
                // the server closes with "policy violation" when the token is unknown
                onState(State.AuthFailed)
                synchronized(this@Receiver) { stopped = true }
                return
            }
            if (!ready && code == -1 && isUnauthorizedNow()) return
            scheduleReconnect(why)
        }
    }

    /** A failed handshake is ambiguous (server down vs. bad token), so ask the REST API. */
    private fun isUnauthorizedNow(): Boolean = try {
        Api.listClips(serverUrl, token, 1)
        false
    } catch (e: Api.ApiException) {
        if (e.message == "unauthorized") {
            onState(State.AuthFailed)
            synchronized(this) { stopped = true }
            true
        } else false
    }

    /** @return true if the group key changed (and [State.KeyChanged] was reported). */
    private fun verifyGroup(): Boolean {
        val me = try {
            Api.me(serverUrl, token).also {
                answered = true
                onState(State.Verified)
            }
        } catch (e: Api.ApiException) {
            if (e.message == "unauthorized") {
                answered = true
                onState(State.AuthFailed)
                synchronized(this) { stopped = true }
            }
            return false
        }
        val fresh = try {
            Account.unwrapKey(accountKey, me.wrappedGroupKey)
        } catch (e: Crypto.CryptoException) {
            onState(State.Notice("Could not unlock this device's group. Sign in again."))
            return false
        }
        if (fresh.contentEquals(key)) return false
        onState(State.KeyChanged(fresh, me.groupId, me.groupName))
        return true
    }

    private fun catchUp() {
        val newest = try {
            Api.listClips(serverUrl, token, 1).firstOrNull()
        } catch (e: Api.ApiException) {
            return
        } ?: return
        handle(newest.id, newest.payload, true)
    }
}
