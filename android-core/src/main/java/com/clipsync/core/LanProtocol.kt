package com.clipsync.core

import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Same-network sync: the numbers and frames, with no networking. See docs/protocol.md section 5; the vectors in
 * tests/vectors/lan.json are produced by the Mac agent and must be reproduced here byte for byte.
 */
object LanProtocol {
    const val VERSION = 1
    const val SERVICE_TYPE = "_clipsync._tcp"

    private val random = SecureRandom()
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val unb64 = Base64.getUrlDecoder()

    private fun hmac(key: ByteArray, vararg chunks: ByteArray): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        for (c in chunks) m.update(c)
        return m.doFinal()
    }

    /** HKDF-SHA256 with a 32-byte output (one block). */
    internal fun hkdf(ikm: ByteArray, salt: ByteArray, info: String): ByteArray {
        val prk = hmac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        return hmac(prk, info.toByteArray(Charsets.UTF_8), byteArrayOf(1))
    }

    fun authKey(groupKey: ByteArray): ByteArray = hkdf(groupKey, ByteArray(32), "clipsync/v2/lan-auth")

    /** What goes into the mDNS record: equal for devices of one group, useless without the key. */
    fun groupTag(groupKey: ByteArray): String = b64.encodeToString(hkdf(groupKey, ByteArray(32), "clipsync/v2/lan-id").copyOfRange(0, 9))

    private fun mac(key: ByteArray, label: String, vararg parts: String): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        m.update(label.toByteArray(Charsets.UTF_8))
        for (p in parts) {
            val bytes = p.toByteArray(Charsets.UTF_8)
            m.update(byteArrayOf((bytes.size ushr 24).toByte(), (bytes.size ushr 16).toByte(), (bytes.size ushr 8).toByte(), bytes.size.toByte()))
            m.update(bytes)
        }
        return m.doFinal()
    }

    fun clientMac(authKey: ByteArray, sn: String, cn: String, dialerId: String, listenerId: String): String =
        b64.encodeToString(mac(authKey, "clipsync-lan-client", sn, cn, dialerId, listenerId))

    fun serverMac(authKey: ByteArray, sn: String, cn: String, dialerId: String, listenerId: String): String =
        b64.encodeToString(mac(authKey, "clipsync-lan-server", sn, cn, dialerId, listenerId))

    /** Constant-time check of a base64url MAC against the expected one. */
    fun same(expected: String, given: String): Boolean {
        val g = try { unb64.decode(given) } catch (e: IllegalArgumentException) { return false }
        return MessageDigest.isEqual(unb64.decode(expected), g)
    }

    class SessionKeys(val dialerToListener: ByteArray, val listenerToDialer: ByteArray)

    fun sessionKeys(authKey: ByteArray, sn: String, cn: String, dialerId: String, listenerId: String): SessionKeys {
        val salt = (sn + "|" + cn).toByteArray(Charsets.UTF_8)
        return SessionKeys(
            hkdf(authKey, salt, "clipsync/v2/lan-session/d2l/$dialerId/$listenerId"),
            hkdf(authKey, salt, "clipsync/v2/lan-session/l2d/$dialerId/$listenerId"),
        )
    }

    /** A frame after the handshake: counter, the inner JSON as a string, and a MAC over both. */
    fun seal(key: ByteArray, counter: Long, inner: String): String =
        JSONObject().put("n", counter).put("d", inner).put("m", b64.encodeToString(mac(key, "clipsync-lan-frame", counter.toString(), inner))).toString()

    /** The inner frame if this is exactly frame number [expected] with a valid MAC, else null. */
    fun open(key: ByteArray, expected: Long, text: String): String? {
        val v = parseObject(text) ?: return null
        if (!v.has("n") || !v.has("d") || !v.has("m")) return null
        val n = v.optLong("n", -1)
        val d = v.opt("d") as? String ?: return null
        val m = v.opt("m") as? String ?: return null
        if (n != expected) return null
        return if (same(b64.encodeToString(mac(key, "clipsync-lan-frame", n.toString(), d)), m)) d else null
    }

    /**
     * org.json parses recursively: a message made of thousands of `[` would end in a StackOverflowError, which kills the app.
     * This linear scan refuses nesting deeper than [maxDepth] (brackets inside strings are skipped) before anything is parsed.
     */
    fun shallow(text: String, maxDepth: Int = 16): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (ch in text) {
            if (inString) {
                if (escaped) escaped = false else if (ch == '\\') escaped = true else if (ch == '"') inString = false
            } else when (ch) {
                '"' -> inString = true
                '{', '[' -> if (++depth > maxDepth) return false
                '}', ']' -> depth--
            }
        }
        return true
    }

    /** Parses a frame from the network, or null if it is too deeply nested or not JSON. */
    fun parseObject(text: String): JSONObject? = if (!shallow(text)) null else try { JSONObject(text) } catch (e: Exception) { null }

    fun newNonce(): String = b64.encodeToString(ByteArray(16).also(random::nextBytes))

    /** A random id for this run, in the form the protocol accepts. */
    fun newDeviceId(): String = java.util.UUID.randomUUID().toString().replace("-", "")

    fun validDeviceId(id: String) = id.isNotEmpty() && id.length <= 64 && id.all { it.isLetterOrDigit() && it.code < 128 || it == '-' }
}
