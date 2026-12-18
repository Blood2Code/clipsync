package com.clipsync.core

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.text.Normalizer
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Account keys (v2). The password never leaves the phone:
 *   password --NFKC--> Argon2id --> master key --HKDF--> auth key (proves identity to the server)
 *                                           \--HKDF--> kek      (unwraps the account key; stays here)
 * The account key is stored on the server wrapped with the kek; every group key is wrapped with the account key.
 * tests/vectors/account.json pins each step, shared with the web page and the Mac agent.
 */
object Account {
    data class Kdf(val memoryKiB: Int, val iterations: Int, val parallelism: Int) {
        /** A server that asks for weaker parameters than ours would make the password cheaper to guess. */
        fun check() {
            require(memoryKiB >= DEFAULT.memoryKiB && iterations >= DEFAULT.iterations) {
                "The server asked for weaker password hashing than this app allows"
            }
            require(memoryKiB <= 1_048_576 && iterations <= 20 && parallelism in 1..8) {
                "The server asked for unreasonable password hashing settings"
            }
        }
    }

    val DEFAULT = Kdf(memoryKiB = 65536, iterations = 3, parallelism = 1)

    class Derived(val masterKey: ByteArray, val authKey: String, val kek: ByteArray)

    /** Slow on purpose (64 MiB, about a second or two on a phone): never call it on the main thread. */
    fun derive(password: String, saltB64Url: String, kdf: Kdf = DEFAULT): Derived {
        kdf.check()
        val salt = Base64.getUrlDecoder().decode(saltB64Url)
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(kdf.iterations)
            .withMemoryAsKB(kdf.memoryKiB)
            .withParallelism(kdf.parallelism)
            .withSalt(salt)
            .build()
        val master = ByteArray(32)
        Argon2BytesGenerator().apply { init(params) }
            .generateBytes(Normalizer.normalize(password, Normalizer.Form.NFKC).toByteArray(Charsets.UTF_8), master)
        return Derived(
            masterKey = master,
            authKey = Base64.getUrlEncoder().withoutPadding().encodeToString(hkdf(master, "clipsync/v2/auth")),
            kek = hkdf(master, "clipsync/v2/kek"),
        )
    }

    /** HKDF-SHA256 with no salt, one output block (32 bytes). */
    internal fun hkdf(ikm: ByteArray, info: String): ByteArray = hkdf(ikm, ByteArray(32), info)

    /** With a salt (RFC 5869 extract step); an absent salt is a block of zeros, which is what the overload above passes. */
    internal fun hkdf(ikm: ByteArray, salt: ByteArray, info: String): ByteArray {
        val extract = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(if (salt.isEmpty()) ByteArray(32) else salt, "HmacSHA256")) }
        val prk = extract.doFinal(ikm)
        val expand = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(prk, "HmacSHA256")) }
        expand.update(info.toByteArray(Charsets.UTF_8))
        expand.update(1)
        return expand.doFinal()
    }

    /** wrapped = base64(nonce || AES-GCM(wrapper, key) || tag) */
    fun wrapKey(wrapper: ByteArray, key: ByteArray): String = Crypto.encryptBytes(wrapper, key)

    fun unwrapKey(wrapper: ByteArray, wrapped: String): ByteArray {
        val key = Crypto.decryptBytes(wrapper, wrapped)
        if (key.size != Crypto.KEY_LEN) throw Crypto.CryptoException("a wrapped key must hold ${Crypto.KEY_LEN} bytes")
        return key
    }
}
