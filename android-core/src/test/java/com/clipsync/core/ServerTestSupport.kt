package com.clipsync.core

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64
import java.util.UUID

/** Helpers for the tests that talk to a real server (CLIPSYNC_E2E_SERVER). */
class ServerTestSupport(val server: String) {
    fun call(method: String, path: String, token: String?, body: JSONObject?): Pair<Int, String> {
        val c = URL("$server$path").openConnection() as HttpURLConnection
        c.requestMethod = method
        if (token != null) c.setRequestProperty("Authorization", "Bearer $token")
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write(body.toString().toByteArray()) }
        }
        val s = if (c.responseCode >= 400) c.errorStream else c.inputStream
        return c.responseCode to (s?.readBytes()?.toString(Charsets.UTF_8) ?: "")
    }

    class Account(val username: String, val password: String, val first: Session.SignedIn)

    /** Registers like the web page does: the password becomes keys on the client; the server gets only derived values. */
    fun register(prefix: String): Account {
        val user = prefix + UUID.randomUUID().toString().replace("-", "").take(10)
        val pass = "android-e2e-password-1234"
        val salt = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16).also(java.security.SecureRandom()::nextBytes))
        val derived = com.clipsync.core.Account.derive(pass, salt)
        val accountKey = Crypto.generateKey()
        val groupKey = Crypto.generateKey()
        val (status, body) = call("POST", "/api/auth/register", null, JSONObject()
            .put("username", user).put("salt", salt).put("authKey", derived.authKey).put("groupName", "Default")
            .put("wrappedAccountKey", com.clipsync.core.Account.wrapKey(derived.kek, accountKey))
            .put("wrappedGroupKey", com.clipsync.core.Account.wrapKey(accountKey, groupKey))
            .put("deviceName", "registered").put("kind", "mac"))
        check(status == 201) { "register failed: $status $body" }
        val j = JSONObject(body)
        return Account(user, pass, Session.SignedIn(j.getString("token"), accountKey, groupKey, j.getString("groupId"), "Default", user))
    }

    fun newGroup(token: String, accountKey: ByteArray, name: String): Pair<String, ByteArray> {
        val key = Crypto.generateKey()
        val (status, body) = call("POST", "/api/groups", token, JSONObject()
            .put("name", name).put("wrappedKey", com.clipsync.core.Account.wrapKey(accountKey, key)))
        check(status == 201) { "group failed: $status $body" }
        return JSONObject(body).getString("id") to key
    }

    fun deviceIdByName(token: String, name: String): String {
        val arr = org.json.JSONArray(call("GET", "/api/devices", token, null).second)
        for (i in 0 until arr.length()) if (arr.getJSONObject(i).getString("name") == name) return arr.getJSONObject(i).getString("id")
        error("no device named $name")
    }

    fun moveDevice(token: String, deviceId: String, groupId: String) {
        check(call("PUT", "/api/devices/$deviceId/group", token, JSONObject().put("groupId", groupId)).first == 200)
    }
}
