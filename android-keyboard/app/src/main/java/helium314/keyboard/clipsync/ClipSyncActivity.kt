// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.clipsync

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.EditText
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.clipsync.core.Api
import com.clipsync.core.Blob
import com.clipsync.core.Crypto
import com.clipsync.core.FileNames
import com.clipsync.core.SendOutcome
import com.clipsync.core.Sender
import com.clipsync.core.PairingUri
import com.clipsync.core.Session
import com.clipsync.core.Store
import com.clipsync.core.UrlRules
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import helium314.keyboard.latin.R
import java.util.concurrent.Executors

/** ClipSync settings: pair with the Mac, turn automatic sending on or off, limits. */
class ClipSyncActivity : ComponentActivity() {
    private lateinit var store: Store
    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var server: EditText
    private lateinit var maxKb: EditText
    private lateinit var enable: Switch
    private lateinit var username: EditText
    private lateinit var password: EditText
    private lateinit var signIn: Button
    private lateinit var receive: Switch
    private lateinit var lan: Switch
    private var tab = 0 // 0 = home, 1 = settings

    private val filePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            toast(getString(R.string.clipsync_image_preparing))
            io.execute {
                val outcome = Sender.sendFile(this, uri)
                runOnUiThread { toast(if (outcome is SendOutcome.Rejected) outcome.reason else getString(R.string.clipsync_toast_sent)); loadRecent() }
            }
        }
    }
    private val io = Executors.newSingleThreadExecutor()

    private val scanner = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let(::pair)
    }

    private val localNetworkPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) {
            store.lanSync = false
            lan.isChecked = false
            toast(getString(R.string.clipsync_lan_denied))
        } else if (store.receiveEnabled && store.isPaired()) ReceiveService.start(this)
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        startReceiving() // the service also runs with the notification hidden
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.clipsync_activity)
        title = getString(R.string.clipsync_title)
        // Android 15 draws apps edge to edge: keep the content out from under the status and navigation bars
        androidx.core.view.ViewCompat.setOnApplyWindowInsetsListener(findViewById(android.R.id.content)) { v, insets ->
            val bars = insets.getInsets(androidx.core.view.WindowInsetsCompat.Type.systemBars() or androidx.core.view.WindowInsetsCompat.Type.displayCutout())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        store = Store(this)
        status = findViewById(R.id.clipsync_status)
        detail = findViewById(R.id.clipsync_detail)
        server = findViewById(R.id.clipsync_server)
        maxKb = findViewById(R.id.clipsync_max_kb)
        enable = findViewById(R.id.clipsync_enable)
        username = findViewById(R.id.clipsync_username)
        password = findViewById(R.id.clipsync_password)
        signIn = findViewById(R.id.clipsync_signin)
        signIn.setOnClickListener { signInWithPassword() }
        receive = findViewById(R.id.clipsync_receive)
        receive.setOnCheckedChangeListener { button, checked ->
            when {
                checked && !store.isPaired() -> { button.isChecked = false; toast(getString(R.string.clipsync_recv_need_pair)) }
                checked -> {
                    store.receiveEnabled = true
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
                        notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                    else startReceiving()
                }
                else -> { store.receiveEnabled = false; ReceiveService.stop(this) }
            }
        }
        lan = findViewById(R.id.clipsync_lan)
        lan.setOnCheckedChangeListener { button, checked ->
            if (!button.isPressed) return@setOnCheckedChangeListener // set by code, not by the user
            store.lanSync = checked
            store.lastVerified = if (checked) System.currentTimeMillis() else 0L
            if (checked && Build.VERSION.SDK_INT >= 37 && checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED)
                localNetworkPermission.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
            else if (store.receiveEnabled && store.isPaired()) ReceiveService.start(this) // restarts the service with the new setting
        }
        findViewById<View>(R.id.cs_tab_home).setOnClickListener { tab = 0; showPages() }
        findViewById<View>(R.id.cs_tab_settings).setOnClickListener { tab = 1; showPages() }
        findViewById<Button>(R.id.cs_send_file).setOnClickListener { filePicker.launch(arrayOf("*/*")) }
        findViewById<Button>(R.id.cs_send_clip).setOnClickListener {
            val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
            val clip = cm.primaryClip
            val extras = clip?.description?.extras
            val sensitive = extras != null && (extras.getBoolean("android.content.extra.IS_SENSITIVE", false) ||
                (Build.VERSION.SDK_INT >= 33 && extras.getBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, false)))
            if (sensitive) return@setOnClickListener toast(getString(R.string.clipsync_err_sensitive))
            val text = if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(this)?.toString().orEmpty() else ""
            if (text.isEmpty()) toast(getString(R.string.clipsync_err_clipboard_empty))
            else io.execute {
                val outcome = Sender.send(this, text)
                runOnUiThread { toast(if (outcome is SendOutcome.Rejected) outcome.reason else getString(R.string.clipsync_toast_sent)); loadRecent() }
            }
        }
        // the keyboard is optional: nothing here changes the active keyboard unless the user taps it
        findViewById<View>(R.id.clipsync_pick_keyboard).setOnClickListener {
            (getSystemService(INPUT_METHOD_SERVICE) as android.view.inputmethod.InputMethodManager).showInputMethodPicker()
        }
        findViewById<View>(R.id.clipsync_keyboard_settings).setOnClickListener {
            startActivity(Intent(this, helium314.keyboard.settings.SettingsActivity::class.java))
        }
        findViewById<View>(R.id.clipsync_use_keyboard).setOnClickListener {
            startActivity(Intent(this, helium314.keyboard.settings.SettingsActivity::class.java).putExtra("clipsync_setup", true))
        }
        findViewById<View>(R.id.clipsync_battery).setOnClickListener {
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }

        findViewById<Button>(R.id.clipsync_scan).setOnClickListener {
            scanner.launch(
                ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                    .setPrompt(getString(R.string.clipsync_scan_prompt)).setBeepEnabled(false).setOrientationLocked(false)
            )
        }
        findViewById<Button>(R.id.clipsync_save).setOnClickListener { save() }
        findViewById<Button>(R.id.clipsync_unpair).setOnClickListener {
            store.unpair()
            store.keyboardAutoSend = false
            enable.isChecked = false
            store.receiveEnabled = false
            ReceiveService.stop(this)
            receive.isChecked = false
            toast(getString(R.string.clipsync_unpaired))
            refresh()
            showPages()
        }
        enable.setOnCheckedChangeListener { button, checked ->
            if (checked && !store.isPaired()) {
                button.isChecked = false
                toast(getString(R.string.clipsync_pair_first))
            } else {
                store.keyboardAutoSend = checked
            }
        }
    }

    override fun onResume() {
        super.onResume()
        server.setText(store.serverUrl.ifEmpty { getString(R.string.clipsync_default_server) })
        username.setText(store.username)
        maxKb.setText(store.maxKb.toString())
        enable.isChecked = store.keyboardAutoSend
        receive.isChecked = store.receiveEnabled
        lan.isChecked = store.lanSync
        startReceiving() // the system may have stopped the service while the app was away
        refresh()
        showPages()
    }

    /** Signed out: only the sign-in form. Signed in: Home or Settings with the tab bar. */
    private fun showPages() {
        val paired = store.isPaired()
        findViewById<View>(R.id.cs_signin_page).visibility = if (paired) View.GONE else View.VISIBLE
        findViewById<View>(R.id.cs_home_page).visibility = if (paired && tab == 0) View.VISIBLE else View.GONE
        findViewById<View>(R.id.cs_settings_page).visibility = if (paired && tab == 1) View.VISIBLE else View.GONE
        findViewById<View>(R.id.cs_tabs).visibility = if (paired) View.VISIBLE else View.GONE
        val on = 0xFF0F62D6.toInt()
        val off = 0xFF5B6472.toInt()
        findViewById<TextView>(R.id.cs_tab_home).setTextColor(if (tab == 0) on else off)
        findViewById<TextView>(R.id.cs_tab_settings).setTextColor(if (tab == 1) on else off)
        findViewById<TextView>(R.id.cs_account).text = "${store.username}\n${store.groupName.takeIf { it.isNotEmpty() }?.let { getString(R.string.clipsync_group, it) }.orEmpty()} · ${store.serverUrl.removePrefix("https://")}"
        if (paired && tab == 0) loadRecent()
    }

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    /** Newest clips of the group, decrypted here: text, image and file announcements as small cards. */
    private fun loadRecent() {
        val key = store.key() ?: return
        val url = store.serverUrl
        val token = store.token() ?: return
        // direct-only mode never asks the server, so there is no list to show
        if (store.lanSync) { renderRecent(null); return }
        io.execute {
            val clips = runCatching { Api.listClips(url, token, 15) }.getOrNull()
            val rows = clips?.mapNotNull { c ->
                val text = runCatching { Crypto.decrypt(key, c.payload) }.getOrNull() ?: return@mapNotNull null
                val image = Blob.parseImageMeta(text)
                val file = if (image == null) Blob.parseFileMeta(text) else null
                when {
                    image != null -> Triple(getString(R.string.clipsync_image_item, "${image.w}×${image.h}"), "", null as String?)
                    file != null -> Triple(FileNames.safe(file.name), getString(R.string.clipsync_file_item, "%.1f MB".format(file.size / 1048576.0)), null as String?)
                    else -> Triple(text.lineSequence().firstOrNull().orEmpty().take(80).ifEmpty { "…" }, getString(R.string.clipsync_text_item), text)
                }
            }
            runOnUiThread { renderRecent(rows) }
        }
    }

    private fun renderRecent(rows: List<Triple<String, String, String?>>?) {
        val box = findViewById<LinearLayout>(R.id.cs_recent)
        box.removeAllViews()
        if (rows.isNullOrEmpty()) {
            box.addView(TextView(this).apply { text = getString(R.string.clipsync_recent_empty); setTextColor(0xFF5B6472.toInt()); textSize = 14f })
            return
        }
        for ((title, sub, copyText) in rows) {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(14), dp(12), dp(14), dp(12))
                setBackgroundResource(R.drawable.cs_card)
                (layoutParams ?: LinearLayout.LayoutParams(-1, -2)).also { layoutParams = it }
                (layoutParams as LinearLayout.LayoutParams).bottomMargin = dp(10)
                if (copyText != null) {
                    isClickable = true
                    setOnClickListener {
                        (getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager)
                            .setPrimaryClip(com.clipsync.core.ClipMarker.newMarkedClip(copyText))
                        toast(getString(R.string.clipsync_copied))
                    }
                }
            }
            card.addView(TextView(this).apply { text = title; textSize = 15f; setTypeface(typeface, android.graphics.Typeface.BOLD); setTextColor(0xFF14181F.toInt()); maxLines = 2 })
            if (sub.isNotEmpty()) card.addView(TextView(this).apply { text = sub; textSize = 13f; setTextColor(0xFF5B6472.toInt()) })
            box.addView(card)
        }
    }

    private fun startReceiving() {
        if (store.receiveEnabled && store.isPaired()) ReceiveService.start(this)
    }

    private fun save() {
        val kb = maxKb.text.toString().trim().toIntOrNull()
        if (kb == null || kb < 1) return toast(getString(R.string.clipsync_bad_kb))
        val url = try {
            server.text.toString().takeIf { it.isNotBlank() }?.let(UrlRules::normalize) ?: ""
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: "")
        }
        store.maxKb = kb
        store.serverUrl = url
        toast(getString(R.string.clipsync_saved))
        refresh()
    }

    private fun signInWithPassword() {
        val user = username.text.toString().trim()
        val pass = password.text.toString()
        if (user.isEmpty() || pass.isEmpty()) return toast(getString(R.string.clipsync_status_not_paired))
        val url = try {
            UrlRules.normalize(server.text.toString())
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: "")
        }
        status.text = getString(R.string.clipsync_signing_in)
        signIn.isEnabled = false
        io.execute {
            // Argon2id over the password takes a second or two: never on the main thread
            val result = runCatching { Session.signIn(url, user, pass, deviceName()) }
            runOnUiThread { finishSignIn(url, result) }
        }
    }

    private fun pair(qrText: String) {
        val parsed = try {
            PairingUri.parse(qrText)
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: "")
        }
        status.text = getString(R.string.clipsync_pairing)
        io.execute {
            val result = runCatching { Session.pair(parsed, deviceName()) }
            runOnUiThread { finishSignIn(parsed.serverUrl, result) }
        }
    }

    private fun finishSignIn(url: String, result: Result<Session.SignedIn>) {
        signIn.isEnabled = true
        result.onSuccess {
            // a receiver of the previous session must not keep running (or write keys) next to the new one
            ReceiveService.stop(this)
            Session.save(store, url, it)
            server.setText(url)
            password.setText("")
            toast(getString(R.string.clipsync_paired))
            // keyboard-free mode: receiving (and its notification with the Send button) starts right away
            store.receiveEnabled = true
            receive.isChecked = true
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
                notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            else startReceiving()
            tab = 0
        }.onFailure { toast(it.message ?: "") }
        refresh()
        showPages()
    }

    private fun deviceName() = "${Build.MANUFACTURER} ${Build.MODEL} (keyboard)".take(100)

    private fun refresh() {
        detail.text = buildString {
            append(getString(R.string.clipsync_queue, store.queueSize()))
            if (store.lastResult.isNotEmpty()) append("\n").append(getString(R.string.clipsync_last, store.lastResult))
        }
        if (!store.isPaired()) {
            status.text = getString(R.string.clipsync_status_not_paired)
            return
        }
        status.text = getString(R.string.clipsync_status_checking)
        val url = store.serverUrl
        val token = store.token().orEmpty()
        io.execute {
            val r = Api.checkAuth(url, token)
            runOnUiThread {
                status.text = when {
                    r.isFailure -> getString(R.string.clipsync_status_offline)
                    r.getOrNull() == true -> getString(R.string.clipsync_status_connected, url, store.username) +
                        store.groupName.takeIf { it.isNotEmpty() }?.let { "\n" + getString(R.string.clipsync_group, it) }.orEmpty()
                    else -> getString(R.string.clipsync_status_rejected)
                }
            }
        }
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
