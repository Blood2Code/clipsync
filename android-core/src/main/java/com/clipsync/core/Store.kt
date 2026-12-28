package com.clipsync.core

import android.content.Context
import java.io.File

/** App state. Token and key are sealed with the Keystore; everything else is non-secret. */
class Store(context: Context) {
    private val ctx = context.applicationContext
    private val prefs = ctx.getSharedPreferences("clipsync", Context.MODE_PRIVATE)

    var serverUrl: String
        get() = prefs.getString("server", "") ?: ""
        set(v) = prefs.edit().putString("server", v).apply()

    var paused: Boolean
        get() = prefs.getBoolean("paused", false)
        set(v) = prefs.edit().putBoolean("paused", v).apply()

    var maxKb: Int
        get() = prefs.getInt("max_kb", 700)
        set(v) = prefs.edit().putInt("max_kb", v).apply()

    /** Human-readable result of the last send attempt, shown on the main screen. */
    var lastResult: String
        get() = prefs.getString("last", "") ?: ""
        set(v) = prefs.edit().putString("last", v).apply()

    /** Keyboard only: send every copy automatically. Off until the user turns it on. */
    var keyboardAutoSend: Boolean
        get() = prefs.getBoolean("keyboard_auto_send", false)
        set(v) = prefs.edit().putBoolean("keyboard_auto_send", v).apply()

    /** Phone app only: keep a connection open and put clips from the Mac on this phone's clipboard. */
    var receiveEnabled: Boolean
        get() = prefs.getBoolean("receive_enabled", false)
        set(v) = prefs.edit().putBoolean("receive_enabled", v).apply()

    /** Also sync directly with the Macs on the same network. Off until the user turns it on. */
    var lanSync: Boolean
        get() = prefs.getBoolean("lan_sync", false)
        set(v) = prefs.edit().putBoolean("lan_sync", v).apply()

    /** When the server last confirmed this device in direct-only mode (epoch millis, 0 = not yet). */
    var lastVerified: Long
        get() = prefs.getLong("last_verified", 0)
        set(v) = prefs.edit().putLong("last_verified", v).apply()

    /**
     * Direct sync needs a recent answer from the server. No answer yet, one older than 24 hours and one from the future
     * (the clock was set back) all count as expired: the only way back is a real answer from the server.
     */
    fun directExpired(now: Long = System.currentTimeMillis()): Boolean =
        lastVerified.let { it == 0L || it > now + CLOCK_SKEW_MS || now - it > LAN_MAX_OFFLINE_MS }

    var authFailed: Boolean
        get() = prefs.getBoolean("auth_failed", false)
        set(v) = prefs.edit().putBoolean("auth_failed", v).apply()

    fun token(): String? = prefs.getString("token", null)?.let { SecureBox.open(it) }?.toString(Charsets.UTF_8)

    /** The key of the group this device is in: encrypts and decrypts clips. */
    fun key(): ByteArray? = prefs.getString("key", null)?.let { SecureBox.open(it) }?.takeIf { it.size == Crypto.KEY_LEN }

    /** Wraps every group key (and is what a pairing QR carries). Devices paired before v2 do not have it. */
    fun accountKey(): ByteArray? = prefs.getString("account_key", null)?.let { SecureBox.open(it) }?.takeIf { it.size == Crypto.KEY_LEN }

    /** Id and name of this device's group (not secret). */
    var groupId: String
        get() = prefs.getString("group_id", "") ?: ""
        set(v) = prefs.edit().putString("group_id", v).apply()

    var groupName: String
        get() = prefs.getString("group_name", "") ?: ""
        set(v) = prefs.edit().putString("group_name", v).apply()

    var username: String
        get() = prefs.getString("username", "") ?: ""
        set(v) = prefs.edit().putString("username", v).apply()

    fun isPaired(): Boolean = serverUrl.isNotEmpty() && token() != null && key() != null && accountKey() != null

    fun savePairing(server: String, token: String, accountKey: ByteArray, groupKey: ByteArray, groupId: String, groupName: String) {
        prefs.edit()
            .putString("server", server)
            .putString("token", SecureBox.seal(token.toByteArray()))
            .putString("account_key", SecureBox.seal(accountKey))
            .putString("key", SecureBox.seal(groupKey))
            .putString("group_id", groupId)
            .putString("group_name", groupName)
            .putBoolean("auth_failed", false)
            .apply()
    }

    /** The device was moved to another group: from now on this key is used. */
    fun updateGroup(groupKey: ByteArray, groupId: String, groupName: String) {
        prefs.edit()
            .putString("key", SecureBox.seal(groupKey))
            .putString("group_id", groupId)
            .putString("group_name", groupName)
            .apply()
    }

    fun unpair() {
        prefs.edit().remove("token").remove("key").remove("account_key").remove("group_id").remove("group_name")
            .putBoolean("auth_failed", false).apply()
        queueDir().listFiles()?.forEach { it.delete() }
    }

    // ---- offline queue: one file per pending clip. Only ciphertext is ever written here. ----

    private fun queueDir(): File = File(ctx.filesDir, "queue").also { it.mkdirs() }

    fun queueFile(id: String): File = File(queueDir(), "$id.json")

    /** The encrypted image waiting to be uploaded together with its announcement (also ciphertext only). */
    fun blobFile(id: String): File = File(queueDir(), "$id.blob")

    /** Removes a delivered or abandoned queue entry together with its image. */
    fun deleteQueued(id: String) {
        queueFile(id).delete()
        blobFile(id).delete()
    }

    fun queueFiles(): List<File> = queueDir().listFiles { f -> f.name.endsWith(".json") }?.toList() ?: emptyList()

    fun queueSize(): Int = queueFiles().size

    companion object {
        const val LAN_MAX_OFFLINE_MS = 24L * 3600 * 1000
        const val CLOCK_SKEW_MS = 5L * 60 * 1000
    }
}
