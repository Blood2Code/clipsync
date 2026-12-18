package com.clipsync.core

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-GCM, fresh random 12-byte nonce per message.
 * Wire format: standard base64( nonce(12) || ciphertext || tag(16) ), identical to the server, web and Mac clients.
 */
object Crypto {
    const val KEY_LEN = 32
    private const val NONCE_LEN = 12
    private const val TAG_BITS = 128
    private val random = SecureRandom()

    class CryptoException(message: String) : Exception(message)

    fun generateKey(): ByteArray = ByteArray(KEY_LEN).also(random::nextBytes)

    fun keyFromBase64Url(s: String): ByteArray {
        val raw = try {
            Base64.getUrlDecoder().decode(s.trim())
        } catch (e: IllegalArgumentException) {
            throw CryptoException("key is not base64url")
        }
        if (raw.size != KEY_LEN) throw CryptoException("key must be $KEY_LEN bytes, got ${raw.size}")
        return raw
    }

    fun encrypt(key: ByteArray, text: String): String {
        val nonce = ByteArray(NONCE_LEN).also(random::nextBytes)
        return encryptWithNonce(key, nonce, text)
    }

    internal fun encryptWithNonce(key: ByteArray, nonce: ByteArray, text: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        val ct = cipher.doFinal(text.toByteArray(Charsets.UTF_8))
        return Base64.getEncoder().encodeToString(nonce + ct)
    }

    fun decrypt(key: ByteArray, payload: String): String {
        val raw = try {
            Base64.getDecoder().decode(payload)
        } catch (e: IllegalArgumentException) {
            throw CryptoException("payload is not base64")
        }
        if (raw.size < NONCE_LEN + TAG_BITS / 8) throw CryptoException("payload too short")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, raw, 0, NONCE_LEN))
        return try {
            String(cipher.doFinal(raw, NONCE_LEN, raw.size - NONCE_LEN), Charsets.UTF_8)
        } catch (e: Exception) {
            throw CryptoException("decryption failed (wrong key or tampered data)")
        }
    }
}
