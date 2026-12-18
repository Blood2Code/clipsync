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
        /** This device is in another group than the one whose key encrypted the clip: the key is stale. */
        data object WrongGroup : ClipResult
        /** The server refused this clip for good (too large, malformed). Retrying will not help. */
        data class Rejected(val message: String) : ClipResult
        /** Network down or server error: try again later. */
        data class Retry(val message: String) : ClipResult
    }

    class ClaimResult(val token: String, val groupId: String)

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
            if (status == 200 && json != null) return ClaimResult(json.getString("token"), json.getString("groupId"))
            throw ApiException(json?.optString("message")?.takeIf { it.isNotEmpty() } ?: "Server answered HTTP $status")
        } catch (e: IOException) {
            throw ApiException("Cannot reach the server: ${e.message ?: "network error"}")
        } finally {
            c.disconnect()
        }
    }

    fun postClip(server: String, token: String, id: String, payload: String, createdAt: String, groupId: String? = null): ClipResult {
        val c = open("$server/api/clips", "POST", token)
        return try {
            val body = JSONObject().put("id", id).put("payload", payload).put("createdAt", createdAt)
            if (groupId != null) body.put("groupId", groupId)
            val (status, json) = send(c, body)
            val msg = json?.optString("message")?.takeIf { it.isNotEmpty() }
            when {
                status == 201 -> ClipResult.Sent
                status == 200 -> ClipResult.Duplicate
                status == 401 -> ClipResult.Unauthorized
                status == 409 && json?.optString("error") == "wrong_group" -> ClipResult.WrongGroup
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

    /** Uploads raw ciphertext (no base64, no JSON). Streams from [file] so a 10 MB image never sits twice in memory. */
    fun putBlob(server: String, token: String, id: String, file: java.io.File): ClipResult {
        val c = URL("$server/api/blobs/$id").openConnection() as HttpURLConnection
        return try {
            c.requestMethod = "PUT"
            c.connectTimeout = 10_000
            c.readTimeout = 120_000
            c.setRequestProperty("Authorization", "Bearer $token")
            c.setRequestProperty("Content-Type", "application/octet-stream")
            c.doOutput = true
            c.setFixedLengthStreamingMode(file.length())
            try {
                file.inputStream().use { input -> c.outputStream.use { input.copyTo(it, 64 * 1024) } }
            } catch (e: IOException) {
                if (runCatching { c.responseCode }.getOrNull() == null) throw e
            }
            val status = c.responseCode
            val text = (if (status >= 400) c.errorStream else c.inputStream)?.use { it.readBytes().toString(Charsets.UTF_8) }.orEmpty()
            val msg = runCatching { JSONObject(text).optString("message") }.getOrNull()?.takeIf { it.isNotEmpty() }
            when {
                status == 201 -> ClipResult.Sent
                status == 200 -> ClipResult.Duplicate
                status == 401 -> ClipResult.Unauthorized
                status in 400..499 && status != 408 && status != 429 -> ClipResult.Rejected(msg ?: "Server refused the image (HTTP $status)")
                else -> ClipResult.Retry(msg ?: "Server error (HTTP $status)")
            }
        } catch (e: IOException) {
            ClipResult.Retry(e.message ?: "network error")
        } finally {
            c.disconnect()
        }
    }

    /** Downloads ciphertext into [into]. @throws ApiException ("unauthorized" on 401, a readable message otherwise) */
    fun getBlob(server: String, token: String, id: String, into: java.io.File, maxBytes: Long) {
        val c = URL("$server/api/blobs/$id").openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 10_000
            c.readTimeout = 120_000
            c.setRequestProperty("Authorization", "Bearer $token")
            when (val status = c.responseCode) {
                200 -> {
                    if (c.contentLengthLong > maxBytes) throw ApiException("The image is larger than allowed")
                    c.inputStream.use { input ->
                        into.outputStream().use { out ->
                            val buf = ByteArray(64 * 1024)
                            var total = 0L
                            while (true) {
                                val n = input.read(buf)
                                if (n < 0) break
                                total += n
                                if (total > maxBytes) throw ApiException("The image is larger than allowed")
                                out.write(buf, 0, n)
                            }
                        }
                    }
                }
                401 -> throw ApiException("unauthorized")
                404 -> throw ApiException("The image expired and was removed from the server")
                else -> throw ApiException("Server answered HTTP $status")
            }
        } catch (e: ApiException) {
            into.delete()
            throw e
        } catch (e: IOException) {
            into.delete()
            throw ApiException("Cannot download the image: ${e.message ?: "network error"}")
        } finally {
            c.disconnect()
        }
    }

    class Prelogin(val salt: String, val kdf: Account.Kdf)

    /** Where the client finds the password-hashing salt and settings before it can log in. */
    fun prelogin(server: String, username: String): Prelogin {
        val c = open("$server/api/auth/prelogin?username=${java.net.URLEncoder.encode(username, "UTF-8")}", "GET", null)
        try {
            val (status, json) = send(c, null)
            if (status != 200 || json == null) throw ApiException(json?.optString("message")?.takeIf { it.isNotEmpty() } ?: "Server answered HTTP $status")
            return Prelogin(json.getString("salt"), Account.Kdf(json.getInt("memoryKiB"), json.getInt("iterations"), json.getInt("parallelism")))
        } catch (e: IOException) {
            throw ApiException("Cannot reach the server: ${e.message ?: "network error"}")
        } finally {
            c.disconnect()
        }
    }

    class LoginResult(val token: String, val groupId: String)

    /** [authKey] is derived from the password on this phone; the password itself is never sent. */
    fun login(server: String, username: String, authKey: String, deviceName: String): LoginResult {
        val c = open("$server/api/auth/login", "POST", null)
        try {
            val (status, json) = send(c, JSONObject().put("username", username).put("authKey", authKey).put("deviceName", deviceName).put("kind", "android"))
            if (status == 200 && json != null) return LoginResult(json.getString("token"), json.getString("groupId"))
            throw ApiException(json?.optString("message")?.takeIf { it.isNotEmpty() } ?: "Server answered HTTP $status")
        } catch (e: IOException) {
            throw ApiException("Cannot reach the server: ${e.message ?: "network error"}")
        } finally {
            c.disconnect()
        }
    }

    class Me(val username: String, val wrappedAccountKey: String, val groupId: String, val groupName: String, val wrappedGroupKey: String)

    /** Throws [ApiException] ("unauthorized" on 401) and on network errors. */
    fun me(server: String, token: String): Me {
        val c = open("$server/api/me", "GET", token)
        try {
            val (status, json) = send(c, null)
            if (status == 401) throw ApiException("unauthorized")
            if (status != 200 || json == null) throw ApiException("Server answered HTTP $status")
            val g = json.getJSONObject("group")
            return Me(json.getString("username"), json.getString("wrappedAccountKey"), g.getString("id"), g.getString("name"), g.getString("wrappedKey"))
        } catch (e: IOException) {
            throw ApiException("Cannot reach the server: ${e.message ?: "network error"}")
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
