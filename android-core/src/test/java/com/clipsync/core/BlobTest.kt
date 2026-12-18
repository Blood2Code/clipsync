package com.clipsync.core

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/** The blob format must reproduce the shared vectors byte for byte (same as web and Mac). */
class BlobTest {
    private val v = JSONObject(File("../tests/vectors/blob.json").readText())
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun sha(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
    private fun pattern(n: Int) = ByteArray(n) { ((it * 7 + 3) % 256).toByte() }
    private val key = hex(v.getString("groupKeyHex"))
    private val id = v.getString("blobId")

    @Test
    fun reproducesEverySharedVector() {
        val arr = v.getJSONArray("vectors")
        for (i in 0 until arr.length()) {
            val c = arr.getJSONObject(i)
            val plain = pattern(c.getInt("plaintextLength"))
            val blob = Blob.seal(key, id, plain, hex(v.getString("saltHex")))
            assertEquals(c.getString("name"), c.getInt("blobLength"), blob.size)
            assertEquals(c.getString("name"), c.getString("blobSha256"), sha(blob))
            assertArrayEquals(c.getString("name"), plain, Blob.open(key, id, blob))
        }
    }

    @Test
    fun rejectsTruncationTamperingAndTheWrongKey() {
        val blob = Blob.seal(key, id, pattern(150_000))
        val full = Blob.CHUNK + 16
        assertThrows(Blob.BlobException::class.java) { Blob.open(key, id, blob.copyOf(blob.size - full)) }
        assertThrows(Blob.BlobException::class.java) { Blob.open(key, id, blob.copyOf(20 + full)) }
        val flipped = blob.copyOf().also { it[100] = (it[100].toInt() xor 1).toByte() }
        assertThrows(Blob.BlobException::class.java) { Blob.open(key, id, flipped) }
        assertThrows(Blob.BlobException::class.java) { Blob.open(ByteArray(32), id, blob) }
        assertThrows(Blob.BlobException::class.java) { Blob.open(key, id, ByteArray(40)) }
        assertThrows(Blob.BlobException::class.java) { Blob.open(key, "00000000-0000-0000-0000-000000000000", blob) } // announced under another id
    }

    @Test
    fun imageMetaRoundTripAndValidation() {
        val m = Blob.ImageMeta("123e4567-e89b-12d3-a456-426614174000", "image/webp", 800, 600, 1234, "AAAA", "image/jpeg")
        val back = Blob.parseImageMeta(Blob.encodeImageMeta(m))
        assertNotNull(back)
        assertEquals(800, back!!.w)
        assertEquals("AAAA", back.thumb)
        assertNull(Blob.parseImageMeta("hello"))
        assertNull(Blob.parseImageMeta("clipsync:image:v1:{\"blob\":\"../x\",\"mime\":\"image/webp\",\"w\":1,\"h\":1,\"size\":1}"))
        assertNull(Blob.parseImageMeta("clipsync:image:v1:{\"blob\":\"123e4567-e89b-12d3-a456-426614174000\",\"mime\":\"text/html\",\"w\":1,\"h\":1,\"size\":1}"))
    }
}
