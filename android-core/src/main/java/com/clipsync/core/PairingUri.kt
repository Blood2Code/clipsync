package com.clipsync.core

import java.net.URLDecoder

/** Content of the QR the Mac shows: clipsync://pair?s=<server>&c=<one-time code>&k=<key base64url>. */
data class PairingUri(val serverUrl: String, val code: String, val key: ByteArray) {
    companion object {
        /** @throws IllegalArgumentException with a message that is safe to show to the user */
        fun parse(text: String): PairingUri {
            val t = text.trim()
            require(t.startsWith("clipsync://pair?")) { "This QR is not a ClipSync pairing code" }
            val params = t.substringAfter('?').split('&').filter { it.contains('=') }.associate {
                val (k, v) = it.split('=', limit = 2)
                k to URLDecoder.decode(v, "UTF-8")
            }
            val server = UrlRules.normalize(params["s"] ?: throw IllegalArgumentException("QR has no server address"))
            val code = params["c"]?.takeIf { it.isNotBlank() } ?: throw IllegalArgumentException("QR has no pairing code")
            val key = try {
                Crypto.keyFromBase64Url(params["k"] ?: throw IllegalArgumentException("QR has no key"))
            } catch (e: Crypto.CryptoException) {
                throw IllegalArgumentException("QR has an invalid key")
            }
            return PairingUri(server, code, key)
        }
    }
}

object UrlRules {
    /** https:// anywhere; http:// only for local testing hosts. Returns the URL without a trailing slash. */
    fun normalize(input: String): String {
        val s = input.trim().trimEnd('/')
        val scheme = s.substringBefore("://", "")
        val host = s.substringAfter("://", "").substringBefore('/').substringBefore(':')
        require(scheme.isNotEmpty() && host.isNotEmpty()) { "Server address must start with https://" }
        when (scheme) {
            "https" -> {}
            "http" -> require(host in setOf("localhost", "127.0.0.1", "10.0.2.2")) {
                "Plain http is only allowed for local testing; use https://"
            }
            else -> throw IllegalArgumentException("Server address must start with https://")
        }
        return s
    }
}
