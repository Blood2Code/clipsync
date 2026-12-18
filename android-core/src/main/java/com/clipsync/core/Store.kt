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

    var authFailed: Boolean
        get() = prefs.getBoolean("auth_failed", false)
        set(v) = prefs.edit().putBoolean("auth_failed", v).apply()

    fun token(): String? = prefs.getString("token", null)?.let { SecureBox.open(it) }?.toString(Charsets.UTF_8)

    fun key(): ByteArray? = prefs.getString("key", null)?.let { SecureBox.open(it) }?.takeIf { it.size == Crypto.KEY_LEN }

    fun isPaired(): Boolean = serverUrl.isNotEmpty() && token() != null && key() != null

    fun savePairing(server: String, token: String, key: ByteArray) {
        prefs.edit()
            .putString("server", server)
            .putString("token", SecureBox.seal(token.toByteArray()))
            .putString("key", SecureBox.seal(key))
            .putBoolean("auth_failed", false)
            .apply()
    }

    fun unpair() {
        prefs.edit().remove("token").remove("key").putBoolean("auth_failed", false).apply()
        queueFiles().forEach { it.delete() }
    }

    // ---- offline queue: one file per pending clip. Only ciphertext is ever written here. ----

    private fun queueDir(): File = File(ctx.filesDir, "queue").also { it.mkdirs() }

    fun queueFile(id: String): File = File(queueDir(), "$id.json")

    fun queueFiles(): List<File> = queueDir().listFiles { f -> f.name.endsWith(".json") }?.toList() ?: emptyList()

    fun queueSize(): Int = queueFiles().size
}
