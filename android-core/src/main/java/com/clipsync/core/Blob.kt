package com.clipsync.core

import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Encrypted blob format "CSB1" (images now, files later), defined byte for byte in scripts/gen-blob-vectors.mjs:
 *   blob  = "CSB1" || salt(16) || chunk_0 || ... || chunk_n
 *   key   = HKDF-SHA256(group key, salt, "clipsync/v2/blob")
 *   chunk = AES-256-GCM(key, nonce = 11-byte big-endian counter || final flag, aad = blob id as lowercase text, up to 64 KiB) -> ciphertext || tag
 * The blob id as AAD binds the ciphertext to the clip that announces it: a server cannot swap in another image.
 * The final flag makes a cut-off or reordered blob fail authentication instead of decoding to a shorter image.
 */
object Blob {
    private val MAGIC = byteArrayOf(0x43, 0x53, 0x42, 0x31) // "CSB1"
    private const val SALT_LEN = 16
    private const val HEADER = 4 + SALT_LEN
    const val CHUNK = 65536
    private const val TAG = 16

    class BlobException(message: String) : Exception(message)

    private fun key(groupKey: ByteArray, salt: ByteArray) = SecretKeySpec(Account.hkdf(groupKey, salt, "clipsync/v2/blob"), "AES")

    private fun nonce(index: Long, last: Boolean): ByteArray {
        val n = ByteArray(12)
        for (i in 0 until 8) n[3 + i] = (index ushr (8 * (7 - i))).toByte()
        n[11] = if (last) 1 else 0
        return n
    }

    const val MAX_IMAGE_BYTES = 10L * 1024 * 1024

    /** Largest ciphertext for an image of [size] bytes: header plus one tag per 64 KiB chunk. */
    fun maxBlobBytes(size: Long): Long = size + HEADER + (size / CHUNK + 1) * TAG

    private fun aad(blobId: String) = blobId.lowercase().toByteArray(Charsets.US_ASCII)

    fun seal(groupKey: ByteArray, blobId: String, plain: ByteArray): ByteArray =
        seal(groupKey, blobId, plain, ByteArray(SALT_LEN).also(SecureRandom()::nextBytes))

    internal fun seal(groupKey: ByteArray, blobId: String, plain: ByteArray, salt: ByteArray): ByteArray {
        val k = key(groupKey, salt)
        val count = maxOf(1, (plain.size + CHUNK - 1) / CHUNK)
        val out = java.io.ByteArrayOutputStream(HEADER + plain.size + count * TAG)
        out.write(MAGIC)
        out.write(salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        for (i in 0 until count) {
            cipher.init(Cipher.ENCRYPT_MODE, k, GCMParameterSpec(TAG * 8, nonce(i.toLong(), i == count - 1)))
            cipher.updateAAD(aad(blobId))
            val from = minOf(i * CHUNK, plain.size)
            val to = minOf((i + 1) * CHUNK, plain.size)
            out.write(cipher.doFinal(plain, from, to - from))
        }
        return out.toByteArray()
    }

    fun open(groupKey: ByteArray, blobId: String, blob: ByteArray): ByteArray {
        if (blob.size < HEADER + TAG || !blob.copyOfRange(0, 4).contentEquals(MAGIC)) throw BlobException("not an encrypted blob")
        val k = key(groupKey, blob.copyOfRange(4, HEADER))
        val body = blob.size - HEADER
        val full = CHUNK + TAG
        val count = maxOf(1, (body + full - 1) / full)
        val out = java.io.ByteArrayOutputStream(body)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        try {
            for (i in 0 until count) {
                cipher.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(TAG * 8, nonce(i.toLong(), i == count - 1)))
                cipher.updateAAD(aad(blobId))
                val from = HEADER + i * full
                out.write(cipher.doFinal(blob, from, minOf(full, blob.size - from)))
            }
        } catch (e: java.security.GeneralSecurityException) {
            throw BlobException("image is damaged or the key is wrong")
        }
        return out.toByteArray()
    }

    // ---- the clip that announces an image: an ordinary encrypted text clip, prefix + JSON ----

    const val IMAGE_PREFIX = "clipsync:image:v1:"

    class ImageMeta(val blob: String, val mime: String, val w: Int, val h: Int, val size: Long, val thumb: String?, val thumbMime: String?)

    fun encodeImageMeta(m: ImageMeta): String = IMAGE_PREFIX + JSONObject()
        .put("blob", m.blob).put("mime", m.mime).put("w", m.w).put("h", m.h).put("size", m.size)
        .apply { if (m.thumb != null) { put("thumb", m.thumb); put("thumbMime", m.thumbMime ?: "image/jpeg") } }
        .toString()

    fun parseImageMeta(text: String): ImageMeta? {
        if (!text.startsWith(IMAGE_PREFIX)) return null
        return try {
            val j = JSONObject(text.substring(IMAGE_PREFIX.length))
            val blob = j.getString("blob")
            val mime = j.getString("mime")
            val size = j.getLong("size")
            if (!Regex("[0-9a-fA-F-]{36}").matches(blob) || mime !in setOf("image/webp", "image/jpeg", "image/png", "image/gif") || size !in 0..MAX_IMAGE_BYTES) return null
            ImageMeta(blob, mime, j.getInt("w"), j.getInt("h"), size, j.optString("thumb").ifEmpty { null }, j.optString("thumbMime").ifEmpty { null })
        } catch (e: Exception) {
            null
        }
    }

    // ---- files: same blob, announced by "clipsync:file:v1:{json}" ----

    const val FILE_PREFIX = "clipsync:file:v1:"
    /** What the server stores. */
    const val MAX_FILE_BYTES = 25L * 1024 * 1024
    /** What an announcement may claim: files between the two limits travel only directly between devices on one network. */
    const val MAX_LAN_FILE_BYTES = 50L * 1024 * 1024

    /** [name] is untrusted: always pass it through [FileNames.safe] before using it as a file name. */
    class FileMeta(val blob: String, val name: String, val mime: String, val size: Long)

    fun encodeFileMeta(m: FileMeta): String = FILE_PREFIX + JSONObject()
        .put("blob", m.blob).put("name", m.name).put("mime", m.mime).put("size", m.size).toString()

    fun parseFileMeta(text: String): FileMeta? {
        if (!text.startsWith(FILE_PREFIX)) return null
        return try {
            val j = JSONObject(text.substring(FILE_PREFIX.length))
            val blob = j.getString("blob")
            val name = j.getString("name")
            val mime = j.getString("mime")
            val size = j.getLong("size")
            if (!Regex("[0-9a-fA-F-]{36}").matches(blob) || name.length > 1000 || mime.length > 200 || size !in 0..MAX_LAN_FILE_BYTES) return null
            FileMeta(blob, name, mime, size)
        } catch (e: Exception) {
            null
        }
    }
}
