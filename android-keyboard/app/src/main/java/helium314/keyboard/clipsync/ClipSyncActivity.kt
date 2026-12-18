// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.clipsync

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.clipsync.core.Api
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
    private val io = Executors.newSingleThreadExecutor()

    private val scanner = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let(::pair)
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        startReceiving() // the service also runs with the notification hidden
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.clipsync_activity)
        title = getString(R.string.clipsync_title)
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
        findViewById<Button>(R.id.clipsync_battery).setOnClickListener {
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
        startReceiving() // the system may have stopped the service while the app was away
        refresh()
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
            startReceiving()
        }.onFailure { toast(it.message ?: "") }
        refresh()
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
