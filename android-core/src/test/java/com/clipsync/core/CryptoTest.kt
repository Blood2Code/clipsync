package com.clipsync.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CryptoTest {
    private val vectors = JSONObject(File("../tests/vectors/crypto.json").readText())
    private val key = Crypto.keyFromBase64Url(vectors.getString("keyBase64Url"))

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    @Test
    fun decryptsSharedVectors() {
        val arr = vectors.getJSONArray("vectors")
        for (i in 0 until arr.length()) {
            val v = arr.getJSONObject(i)
            assertEquals(v.getString("name"), v.getString("plaintext"), Crypto.decrypt(key, v.getString("payload")))
        }
    }

    @Test
    fun reproducesSharedVectorsByteForByte() {
        val arr = vectors.getJSONArray("vectors")
        for (i in 0 until arr.length()) {
            val v = arr.getJSONObject(i)
            val got = Crypto.encryptWithNonce(key, hex(v.getString("nonceHex")), v.getString("plaintext"))
            assertEquals(v.getString("name"), v.getString("payload"), got)
        }
    }

    @Test
    fun rejectsInvalidPayloads() {
        val arr = vectors.getJSONArray("invalid")
        for (i in 0 until arr.length()) {
            val v = arr.getJSONObject(i)
            assertThrows(v.getString("name"), Crypto.CryptoException::class.java) { Crypto.decrypt(key, v.getString("payload")) }
        }
    }

    @Test
    fun roundTripUsesFreshNonce() {
        val k = Crypto.generateKey()
        val a = Crypto.encrypt(k, "same")
        val b = Crypto.encrypt(k, "same")
        assertNotEquals(a, b)
        assertEquals("same", Crypto.decrypt(k, a))
    }

    @Test
    fun wrongKeyFails() {
        val payload = Crypto.encrypt(Crypto.generateKey(), "x")
        assertThrows(Crypto.CryptoException::class.java) { Crypto.decrypt(Crypto.generateKey(), payload) }
    }

    @Test
    fun keyParsing() {
        assertThrows(Crypto.CryptoException::class.java) { Crypto.keyFromBase64Url("c2hvcnQ") }
        assertTrue(Crypto.keyFromBase64Url(vectors.getString("keyBase64Url")).size == 32)
    }
}
