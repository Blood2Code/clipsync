package com.clipsync.core

import org.json.JSONArray
import org.json.JSONObject
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * Same-network sync, phone side: dials the Mac agents that [LanDiscovery] finds (a phone never listens or advertises),
 * proves it holds the group key, and exchanges the same encrypted clips the server relays. See docs/protocol.md section 5.
 *
 * The server stays the path for sign-in, pairing, blobs and for devices that are not on this network; nothing here
 * replaces it. Everything arriving here is untrusted input: sizes, times and ids are checked before the callbacks run.
 */
class LanClient(
    groupKey: ByteArray,
    /** A clip arrived (still encrypted). [apply] is false for old catch-up clips: show them, do not overwrite the clipboard. */
    private val onClip: (id: String, payload: String, apply: Boolean, peer: String) -> Unit,
    /** A peer says this clip was deleted. */
    private val onDeleted: (id: String) -> Unit = {},
    private val onPeers: (count: Int) -> Unit = {},
    val deviceId: String = LanProtocol.newDeviceId(),
) {
    private val authKey = LanProtocol.authKey(groupKey)
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "clipsync-lan").apply { isDaemon = true } }
    private val timer: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "clipsync-lan-timer").apply { isDaemon = true } }
    private val peers = ConcurrentHashMap<String, Conn>()
    private val dialing: MutableSet<String> = ConcurrentHashMap.newKeySet()
    /** Sockets that are connecting or shaking hands, so [stop] can close them too. */
    private val handshaking: MutableSet<RawWebSocket> = ConcurrentHashMap.newKeySet()
    private val seen = LinkedHashSet<String>()
    private val recent = ArrayDeque<Clip>()
    @Volatile private var stopped = false
    private val blobs = BlobCache()
    private val fetches = ConcurrentHashMap<String, Fetch>()

    private class Clip(val id: String, val payload: String, val createdAt: String)

    private inner class Conn(val ws: RawWebSocket, val peerId: String, val address: String, val sendKey: ByteArray, val recvKey: ByteArray) {
        @Volatile var lastFrame = System.nanoTime()
        /** When the writer started the write it is in, 0 if idle: a write stuck for [WRITE_S] closes the connection. */
        @Volatile var writing = 0L
        private val queue = java.util.concurrent.LinkedBlockingQueue<String>(QUEUE)

        /** Never blocks: callers include the keyboard. A peer that does not keep up is dropped. */
        fun send(inner: String) {
            if (!queue.offer(inner)) ws.close()
        }

        /** Blobs we are sending to this peer, by blob id; a new request for the same id replaces (cancels) the old one. */
        val uploads = ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicBoolean>()

        /** For big transfers: waits while the queue is busy, so a transfer never crowds out clips and pings (or gets the peer dropped). */
        fun sendPaced(inner: String, cancelled: java.util.concurrent.atomic.AtomicBoolean): Boolean {
            val limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(WRITE_S)
            while (queue.size > QUEUE / 4) {
                if (cancelled.get() || stopped || System.nanoTime() > limit) return false
                Thread.sleep(2)
            }
            return queue.offer(inner)
        }

        /** One writer per connection, so a stalled peer can only stall its own thread. Counters are numbered here, in order. */
        fun writeLoop() {
            var sent = 0L
            try {
                while (true) {
                    val inner = queue.take()
                    writing = System.nanoTime()
                    ws.sendText(LanProtocol.seal(sendKey, sent, inner))
                    writing = 0
                    sent++
                }
            } catch (e: Throwable) {
                ws.close()
            }
        }
    }

    fun peerCount(): Int = peers.size

    /** Keeps a sealed blob so devices on this network can fetch it from us. */
    fun offerBlob(id: String, sealed: ByteArray) {
        if (validBlobId(id)) blobs.put(id, sealed)
    }

    /**
     * Fetches the sealed blob [blobId] straight from [peer] (at most [maxSealed] bytes). Blocks: call it off the main thread.
     * The caller decrypts it with [Blob.open], which also proves it is the right blob (the id is part of the encryption).
     * @throws java.io.IOException with a reason that can be shown to the user
     */
    fun fetchBlob(peer: String, blobId: String, maxSealed: Long): ByteArray {
        if (!validBlobId(blobId)) throw java.io.IOException("bad blob id")
        val conn = peers[peer] ?: throw java.io.IOException("that device is not connected")
        val fetch = Fetch(peer)
        if (fetches.putIfAbsent(blobId, fetch) != null) throw java.io.IOException("already being fetched")
        try {
            conn.send(JSONObject().put("type", "blob_get").put("id", blobId).toString())
            // chunks of an earlier, abandoned answer to the same id may still be on their way: skip them
            val headDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(BLOB_HEAD_WAIT_S)
            fun left(deadline: Long) = maxOf(0L, deadline - System.nanoTime())
            var first = fetch.queue.poll(left(headDeadline), TimeUnit.NANOSECONDS)
            while (first is BlobMsg.Data) first = fetch.queue.poll(left(headDeadline), TimeUnit.NANOSECONDS)
            val size = when (first) {
                is BlobMsg.Head -> if (first.size in 36..maxSealed) first.size.toInt() else throw java.io.IOException("the file is larger than allowed")
                is BlobMsg.Missing -> throw java.io.IOException("that device no longer has it")
                else -> throw java.io.IOException("that device did not answer")
            }
            val out = java.io.ByteArrayOutputStream(size)
            var next = 0L
            // the whole transfer has a deadline too (a slow trickle of tiny chunks must not hold this thread):
            // 30 s plus the time a 256 KiB/s link would need
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30L + size / (256 * 1024))
            while (out.size() < size) {
                val m = fetch.queue.poll(minOf(left(deadline), TimeUnit.SECONDS.toNanos(BLOB_STALL_S)), TimeUnit.NANOSECONDS)
                // every chunk but the last is exactly BLOB_FRAME_BYTES
                if (m is BlobMsg.Data && m.index == next && out.size() + m.bytes.size <= size &&
                    (m.bytes.size == BLOB_FRAME_BYTES || (m.bytes.isNotEmpty() && out.size() + m.bytes.size == size))) {
                    out.write(m.bytes)
                    next++
                } else if (m is BlobMsg.Missing) throw java.io.IOException("that device no longer has it")
                else throw java.io.IOException("the transfer broke off")
            }
            return out.toByteArray()
        } finally {
            fetches.remove(blobId, fetch)
        }
    }

    /** Dials a Mac found on the network. Does nothing if we are already connected to or dialling that address. */
    fun connect(host: String, port: Int) {
        if (stopped || port !in 1..65535) return
        val address = "$host:$port"
        if (peers.values.any { it.address == address } || dialing.size >= MAX_DIALS || !dialing.add(address)) return
        pool.execute {
            try {
                run(host, port)
            } catch (e: Throwable) {
                // refused, wrong key, timeout, closed, or a hostile peer's message that blew up a parser (StackOverflowError):
                // never let it reach the thread's uncaught-exception handler, which would end the app
            } finally {
                dialing.remove(address)
            }
        }
    }

    /** Sends a clip we created to every connected Mac and remembers it for one that connects later. */
    fun broadcast(id: String, payload: String, createdAt: String) {
        remember(Clip(id, payload, createdAt))
        sendAll(JSONObject().put("type", "clip").put("clip", JSONObject().put("id", id).put("payload", payload).put("createdAt", createdAt)).toString())
    }

    /** A clip was deleted here: stop offering it, refuse it if it comes back, tell the connected Macs. */
    fun forget(id: String) {
        if (forgetLocal(id)) sendAll(deletedFrame(id))
    }

    fun stop() {
        stopped = true
        peers.values.forEach { it.ws.close() }
        peers.clear()
        handshaking.forEach { it.close() }
        timer.shutdownNow()
        pool.shutdownNow()
    }

    private fun sendAll(frame: String) {
        for (c in peers.values) {
            try {
                c.send(frame)
            } catch (e: Exception) {
                c.ws.close()
            }
        }
    }

    // ---------------------------------------------------------------- one connection

    private fun run(host: String, port: Int) {
        val ws = RawWebSocket(host, port)
        var conn: Conn? = null
        handshaking.add(ws)
        // an absolute deadline for connect + upgrade + handshake: a peer that answers one byte at a time cannot hold the thread
        val deadline = timer.schedule({ ws.close() }, HANDSHAKE_TOTAL_S, TimeUnit.SECONDS)
        try {
            ws.connect(HANDSHAKE_MS)
            val hello = LanProtocol.parseObject(ws.readText()) ?: return
            val sn = hello.optString("nonce")
            val sid = hello.optString("id")
            if (hello.optString("type") != "hello" || hello.optInt("v") != LanProtocol.VERSION || sn.isEmpty() || sn.length > 64 ||
                !LanProtocol.validDeviceId(sid) || sid == deviceId) return
            val cn = LanProtocol.newNonce()
            ws.sendText(
                JSONObject().put("type", "auth").put("nonce", cn).put("id", deviceId)
                    .put("mac", LanProtocol.clientMac(authKey, sn, cn, deviceId, sid)).toString()
            )
            val ready = LanProtocol.parseObject(ws.readText()) ?: return
            // the Mac proves it holds the group key too, so a stranger cannot make us trust it
            if (ready.optString("type") != "ready" || !LanProtocol.same(LanProtocol.serverMac(authKey, sn, cn, deviceId, sid), ready.optString("mac"))) return
            val keys = LanProtocol.sessionKeys(authKey, sn, cn, deviceId, sid)
            val c = Conn(ws, sid, "$host:$port", keys.dialerToListener, keys.listenerToDialer)
            if (stopped || peers.putIfAbsent(sid, c) != null) return // one connection per device
            conn = c
            deadline.cancel(false)
            handshaking.remove(ws)
            ws.allowLargeMessages()
            onPeers(peers.size)
            ws.setReadTimeout(0)
            pool.execute(c::writeLoop)
            val ping = timer.scheduleAtFixedRate({ runCatching { c.send("""{"type":"ping"}""") }.onFailure { ws.close() } }, PING_S, PING_S, TimeUnit.SECONDS)
            // a peer that sends nothing authentic for IDLE_S is dropped, whatever else it sends
            // (runs on the timer thread, which never writes to a socket)
            val watchdog = timer.scheduleAtFixedRate({
                val now = System.nanoTime()
                val stuck = c.writing != 0L && now - c.writing > TimeUnit.SECONDS.toNanos(WRITE_S)
                if (stuck || now - c.lastFrame > TimeUnit.SECONDS.toNanos(IDLE_S)) ws.close()
            }, 5, 5, TimeUnit.SECONDS)
            try {
                c.send(recentFrame())
                var received = 0L
                while (true) {
                    val inner = LanProtocol.open(c.recvKey, received, ws.readText()) ?: break // anything but the next authentic frame ends it
                    received++
                    c.lastFrame = System.nanoTime()
                    handle(c, inner)
                }
            } finally {
                ping.cancel(false)
                watchdog.cancel(false)
            }
        } finally {
            deadline.cancel(false)
            handshaking.remove(ws)
            ws.close()
            if (conn != null && peers.remove(conn.peerId, conn)) onPeers(peers.size)
        }
    }

    private fun handle(c: Conn, inner: String) {
        val v = LanProtocol.parseObject(inner) ?: return
        when (v.optString("type")) {
            "clip" -> {
                val clip = v.optJSONObject("clip") ?: return
                if (accept(clip, apply = true, peer = c.peerId) == Accepted.DELETED) runCatching { c.send(deletedFrame(clip.optString("id"))) }
            }
            "deleted" -> {
                val id = v.optString("id")
                if (id.isNotEmpty() && id.length <= MAX_ID && forgetLocal(id)) {
                    onDeleted(id)
                    sendAll(deletedFrame(id))
                }
            }
            "blob_get" -> {
                val id = v.optString("id")
                if (!validBlobId(id)) return
                val data = blobs.get(id)
                if (data == null) {
                    c.send(JSONObject().put("type", "blob_none").put("id", id).toString())
                    return
                }
                // asking again means the first answer is no longer wanted: start over
                val cancelled = java.util.concurrent.atomic.AtomicBoolean(false)
                c.uploads.put(id, cancelled)?.set(true)
                if (c.uploads.size > MAX_UPLOADS_PER_PEER) { c.uploads.remove(id); return }
                pool.execute {
                    try {
                        upload(c, id, data, cancelled)
                    } catch (e: Throwable) {
                        c.ws.close()
                    } finally {
                        c.uploads.remove(id, cancelled)
                    }
                }
            }
            "blob_head", "blob_data", "blob_none" -> {
                val id = v.optString("id")
                // only the device we asked may answer, and only while we are waiting
                val f = fetches[id]?.takeIf { it.peer == c.peerId } ?: return
                val msg: BlobMsg = when (v.optString("type")) {
                    "blob_head" -> BlobMsg.Head(v.optLong("size", -1))
                    "blob_none" -> BlobMsg.Missing
                    else -> {
                        val bytes = try { java.util.Base64.getDecoder().decode(v.optString("d")) } catch (e: IllegalArgumentException) { return }
                        BlobMsg.Data(v.optLong("i", -1), bytes)
                    }
                }
                f.queue.offer(msg)
            }
            "recent" -> {
                // deletions first, so a clip deleted while we were away is not shown
                v.optJSONArray("deleted")?.let { ids ->
                    for (i in 0 until minOf(ids.length(), TOMBSTONES_SENT)) {
                        val id = ids.optString(i)
                        if (id.isNotEmpty() && id.length <= MAX_ID && forgetLocal(id)) onDeleted(id)
                    }
                }
                val list = v.optJSONArray("clips") ?: return
                // newest first on the wire; hand them over oldest first, and only the newest fresh one may touch the clipboard
                for (i in minOf(list.length(), RECENT) - 1 downTo 0) {
                    val clip = list.optJSONObject(i) ?: continue
                    accept(clip, apply = i == 0 && fresh(clip.optString("createdAt")), peer = c.peerId)
                }
            }
        }
    }

    private fun upload(c: Conn, id: String, data: ByteArray, cancelled: java.util.concurrent.atomic.AtomicBoolean) {
        if (!c.sendPaced(JSONObject().put("type", "blob_head").put("id", id).put("size", data.size).toString(), cancelled)) return
        var offset = 0
        var index = 0L
        while (offset < data.size) {
            if (cancelled.get() || stopped) return
            val end = minOf(offset + BLOB_FRAME_BYTES, data.size)
            val d = java.util.Base64.getEncoder().encodeToString(data.copyOfRange(offset, end))
            if (!c.sendPaced(JSONObject().put("type", "blob_data").put("id", id).put("i", index).put("d", d).toString(), cancelled)) {
                c.ws.close() // the peer does not keep up
                return
            }
            offset = end
            index++
        }
    }

    private sealed interface BlobMsg {
        class Head(val size: Long) : BlobMsg
        class Data(val index: Long, val bytes: ByteArray) : BlobMsg
        data object Missing : BlobMsg
    }

    private class Fetch(val peer: String) {
        val queue = java.util.concurrent.LinkedBlockingQueue<BlobMsg>()
    }

    /** Sealed blobs we can serve, newest first, bounded by size and age. */
    private class BlobCache {
        private class Item(val id: String, val data: ByteArray, val at: Long = System.nanoTime())
        private val items = ArrayDeque<Item>()

        @Synchronized
        fun put(id: String, data: ByteArray) {
            items.removeAll { it.id == id || expired(it) }
            items.addFirst(Item(id, data))
            while (items.size > 1 && items.sumOf { it.data.size.toLong() } > BLOB_CACHE_BYTES) items.removeLast()
        }

        @Synchronized
        fun get(id: String): ByteArray? {
            items.removeAll { expired(it) }
            return items.firstOrNull { it.id == id }?.data
        }

        private fun expired(i: Item) = System.nanoTime() - i.at > TimeUnit.SECONDS.toNanos(BLOB_CACHE_AGE_S)
    }

    private enum class Accepted { NEW, IGNORED, DELETED }

    private fun accept(v: JSONObject, apply: Boolean, peer: String): Accepted {
        val id = v.optString("id")
        val payload = v.optString("payload")
        val createdAt = v.optString("createdAt")
        if (id.isEmpty() || id.length > MAX_ID || payload.isEmpty() || payload.length > MAX_MESSAGE || !plausible(createdAt)) return Accepted.IGNORED
        if (isDeleted(id)) return Accepted.DELETED
        if (!remember(Clip(id, payload, createdAt))) return Accepted.IGNORED
        onClip(id, payload, apply, peer)
        return Accepted.NEW
    }

    /** @return true if the clip was new */
    private fun remember(c: Clip): Boolean {
        if (isDeleted(c.id)) return false
        synchronized(seen) {
            if (!seen.add(c.id)) return false
            if (seen.size > SEEN) seen.remove(seen.first())
        }
        synchronized(recent) {
            recent.addFirst(c)
            while (recent.size > RECENT) recent.removeLast()
        }
        return true
    }

    /** @return true if this is news to us */
    private fun forgetLocal(id: String): Boolean {
        synchronized(recent) { recent.removeAll { it.id == id } }
        synchronized(DELETED) {
            if (!DELETED.add(id)) return false
            if (DELETED.size > TOMBSTONES) DELETED.remove(DELETED.first())
        }
        return true
    }

    private fun isDeleted(id: String) = synchronized(DELETED) { id in DELETED }

    private fun recentFrame(): String {
        val clips = JSONArray()
        synchronized(recent) {
            recent.filter { withinSeconds(it.createdAt, RECENT_MAX_AGE_S) }.forEach {
                clips.put(JSONObject().put("id", it.id).put("payload", it.payload).put("createdAt", it.createdAt))
            }
        }
        val deleted = JSONArray()
        synchronized(DELETED) { DELETED.toList().takeLast(TOMBSTONES_SENT).reversed().forEach(deleted::put) }
        return JSONObject().put("type", "recent").put("clips", clips).put("deleted", deleted).toString()
    }

    private fun deletedFrame(id: String) = JSONObject().put("type", "deleted").put("id", id).toString()

    companion object {
        private const val HANDSHAKE_MS = 5000
        private const val HANDSHAKE_TOTAL_S = 10L
        private const val WRITE_S = 10L
        private const val QUEUE = 64
        private const val MAX_DIALS = 8
        private const val PING_S = 25L
        private const val IDLE_S = 75L
        private const val MAX_ID = 64
        private const val MAX_MESSAGE = 2 * 1024 * 1024
        private const val RECENT = 10
        private const val SEEN = 500
        private const val TOMBSTONES = 500
        private const val TOMBSTONES_SENT = 50
        private const val RECENT_MAX_AGE_S = 3600L
        private const val MAX_AGE_S = 24 * 3600L
        private const val MAX_SKEW_S = 300L
        private const val FRESH_S = 60L
        private const val BLOB_FRAME_BYTES = 192 * 1024
        private const val BLOB_CACHE_BYTES = 120L * 1024 * 1024
        private const val BLOB_CACHE_AGE_S = 3600L
        private const val MAX_UPLOADS_PER_PEER = 4
        private const val BLOB_HEAD_WAIT_S = 10L
        private const val BLOB_STALL_S = 20L

        private fun validBlobId(id: String) = id.length == 36 && id.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == '-' }

        /** Deleted clip ids, for the whole run of the app: turning the feature off and on must not forget a deletion. */
        private val DELETED = LinkedHashSet<String>()

        private fun age(createdAt: String): Duration? = try {
            Duration.between(OffsetDateTime.parse(createdAt).toInstant(), Instant.now())
        } catch (e: Exception) {
            null
        }

        private fun withinSeconds(createdAt: String, seconds: Long) = age(createdAt)?.let { it.seconds <= seconds } ?: false

        /** A time a real clip can have: not older than the server keeps clips, not from the future. */
        internal fun plausible(createdAt: String): Boolean = age(createdAt)?.let { it.seconds >= -MAX_SKEW_S && it.seconds <= MAX_AGE_S } ?: false

        internal fun fresh(createdAt: String): Boolean = age(createdAt)?.let { it.seconds in -5..FRESH_S } ?: false
    }
}
