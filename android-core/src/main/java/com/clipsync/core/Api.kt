package com.clipsync.core

import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/** Minimal REST client (no third-party HTTP library, nothing sensitive is logged). */
object Api {
    private const val SERVER_DEFAULT_LIMIT = 1_048_576

    sealed interface ClipResult {
        data object Sent : ClipResult
        data object Duplicate : ClipResult
        data object Unauthorized : ClipResult
        /** The server refused this clip for good (too large, malformed). Retrying will not help. */
        data class Rejected(val message: String) : ClipResult
        /** Network down or server error: try again later. */
        data class Retry(val message: String) : ClipResult
    }

    class ClaimResult(val token: String)

    class ApiException(message: String) : Exception(message)

    private fun open(url: String, method: String, token: String?): HttpURLConnection {
        val c = URL(url).openConnection() as HttpURLConnection
        c.requestMethod = method
        c.connectTimeout = 10_000
        c.readTimeout = 20_000
        c.setRequestProperty("Accept", "application/json")
        if (token != null) c.setRequestProperty("Authorization", "Bearer $token")
        return c
    }

    private fun send(c: HttpURLConnection, body: JSONObject?): Pair<Int, JSONObject?> {
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            try {
                c.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            } catch (e: IOException) {
                // A server that refuses a large body (413) may answer and close before we finished writing.
                // If a response is available, use it; otherwise this is a real network error.
                if (runCatching { c.responseCode }.getOrNull() == null) throw e
            }
        }
        val code = c.responseCode
        val stream = if (code >= 400) c.errorStream else c.inputStream
        val text = stream?.use { it.readBytes().toString(Charsets.UTF_8) }.orEmpty()
        val json = runCatching { JSONObject(text) }.getOrNull()
        return code to json
    }

    /** Swaps the one-time pairing code from the QR for this phone's own device token. */
    fun claim(server: String, code: String, deviceName: String): ClaimResult {
        val c = open("$server/api/pair/claim", "POST", null)
        try {
            val (status, json) = send(c, JSONObject().put("code", code).put("deviceName", deviceName).put("kind", "android"))
            if (status == 200 && json != null) return ClaimResult(json.getString("token"))
            throw ApiException(json?.optString("message")?.takeIf { it.isNotEmpty() } ?: "Server answered HTTP $status")
        } catch (e: IOException) {
            throw ApiException("Cannot reach the server: ${e.message ?: "network error"}")
        } finally {
            c.disconnect()
        }
    }

    fun postClip(server: String, token: String, id: String, payload: String, createdAt: String): ClipResult {
        val c = open("$server/api/clips", "POST", token)
        return try {
            val (status, json) = send(c, JSONObject().put("id", id).put("payload", payload).put("createdAt", createdAt))
            val msg = json?.optString("message")?.takeIf { it.isNotEmpty() }
            when {
                status == 201 -> ClipResult.Sent
                status == 200 -> ClipResult.Duplicate
                status == 401 -> ClipResult.Unauthorized
                status == 413 -> ClipResult.Rejected(msg ?: "Clip is larger than the server allows")
                status in 400..499 && status != 408 && status != 429 -> ClipResult.Rejected(msg ?: "Server rejected the clip (HTTP $status)")
                else -> ClipResult.Retry(msg ?: "Server error (HTTP $status)")
            }
        } catch (e: IOException) {
            // The server drops the connection when a body exceeds its limit (default 1 MiB of base64):
            // retrying a clip that large would never succeed.
            if (payload.length > SERVER_DEFAULT_LIMIT) ClipResult.Rejected("Clip is larger than the server allows")
            else ClipResult.Retry(e.message ?: "network error")
        } finally {
            c.disconnect()
        }
    }

    class ServerClip(val id: String, val payload: String, val createdAt: String)

    /** Newest first. Throws [ApiException] on 401 and on network errors. */
    fun listClips(server: String, token: String, limit: Int): List<ServerClip> {
        val c = open("$server/api/clips?limit=$limit", "GET", token)
        try {
            val code = c.responseCode
            if (code == 401) throw ApiException("unauthorized")
            if (code != 200) throw ApiException("Server answered HTTP $code")
            val arr = org.json.JSONArray(c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) })
            return (0 until arr.length()).map {
                val o = arr.getJSONObject(it)
                ServerClip(o.getString("id"), o.getString("payload"), o.getString("createdAt"))
            }
        } catch (e: IOException) {
            throw ApiException("Cannot reach the server: ${e.message ?: "network error"}")
        } finally {
            c.disconnect()
        }
    }

    /** @return true if the server accepts our token */
    fun checkAuth(server: String, token: String): Result<Boolean> = runCatching {
        val c = open("$server/api/devices", "GET", token)
        try {
            send(c, null).first == 200
        } finally {
            c.disconnect()
        }
    }
}
