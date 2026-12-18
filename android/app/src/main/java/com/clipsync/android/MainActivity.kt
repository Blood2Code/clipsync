package com.clipsync.android

import com.clipsync.core.Api
import com.clipsync.core.PairingUri
import com.clipsync.core.Store
import com.clipsync.core.UrlRules
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import android.Manifest
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {
    private lateinit var store: Store
    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var server: EditText
    private lateinit var maxKb: EditText
    private lateinit var pause: Switch
    private lateinit var receive: Switch
    private val io = Executors.newSingleThreadExecutor()

    private val scanner = registerForActivityResult(ScanContract()) { result ->
        val text = result.contents ?: return@registerForActivityResult
        pair(text)
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        // the service also runs when the notification is hidden, so the answer does not block anything
        startReceiving()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        store = Store(this)
        status = findViewById(R.id.status)
        detail = findViewById(R.id.detail)
        server = findViewById(R.id.server)
        maxKb = findViewById(R.id.maxKb)
        pause = findViewById(R.id.pause)
        receive = findViewById(R.id.receive)

        findViewById<Button>(R.id.scan).setOnClickListener {
            scanner.launch(
                ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt(getString(R.string.scan_prompt))
                    .setBeepEnabled(false).setOrientationLocked(false)
            )
        }
        findViewById<Button>(R.id.sendNow).setOnClickListener {
            startActivity(Intent(this, ClipboardSendActivity::class.java))
        }
        findViewById<Button>(R.id.save).setOnClickListener { saveSettings() }
        findViewById<Button>(R.id.unpair).setOnClickListener {
            store.unpair()
            store.receiveEnabled = false
            ReceiveService.stop(this)
            receive.isChecked = false
            Toast.makeText(this, R.string.unpaired, Toast.LENGTH_SHORT).show()
            refresh()
        }
        receive.setOnCheckedChangeListener { button, checked ->
            when {
                checked && !store.isPaired() -> { button.isChecked = false; toast(getString(R.string.recv_need_pair)) }
                checked -> {
                    store.receiveEnabled = true
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
                        notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                    else startReceiving()
                }
                else -> { store.receiveEnabled = false; ReceiveService.stop(this) }
            }
        }
        findViewById<Button>(R.id.battery).setOnClickListener {
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }
        pause.setOnCheckedChangeListener { _, checked -> store.paused = checked; refresh() }
    }

    override fun onResume() {
        super.onResume()
        server.setText(store.serverUrl)
        maxKb.setText(store.maxKb.toString())
        pause.isChecked = store.paused
        receive.isChecked = store.receiveEnabled
        startReceiving() // the system may have stopped the service while the app was away
        refresh()
    }

    private fun startReceiving() {
        if (store.receiveEnabled) ReceiveService.start(this)
    }

    private fun saveSettings() {
        val kb = maxKb.text.toString().trim().toIntOrNull()
        if (kb == null || kb < 1) return toast(getString(R.string.err_bad_kb))
        val url = try {
            server.text.toString().takeIf { it.isNotBlank() }?.let(UrlRules::normalize) ?: ""
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: "")
        }
        val changed = url != store.serverUrl
        store.maxKb = kb
        store.serverUrl = url
        toast(getString(if (changed) R.string.saved_repair else R.string.saved))
        refresh()
    }

    private fun pair(qrText: String) {
        val parsed = try {
            PairingUri.parse(qrText)
        } catch (e: IllegalArgumentException) {
            return toast(e.message ?: getString(R.string.err_bad_qr))
        }
        status.text = getString(R.string.pairing)
        io.execute {
            val result = runCatching {
                val name = "${Build.MANUFACTURER} ${Build.MODEL}".take(100)
                Api.claim(parsed.serverUrl, parsed.code, name)
            }
            runOnUiThread {
                result.onSuccess {
                    store.savePairing(parsed.serverUrl, it.token, parsed.key)
                    toast(getString(R.string.paired))
                    server.setText(parsed.serverUrl)
                }.onFailure { toast(it.message ?: getString(R.string.err_pair_failed)) }
                refresh()
            }
        }
    }

    private fun refresh() {
        val queued = store.queueSize()
        detail.text = buildString {
            append(getString(R.string.detail_queue, queued))
            if (store.lastResult.isNotEmpty()) append("\n").append(getString(R.string.detail_last, store.lastResult))
        }
        if (!store.isPaired()) {
            status.text = getString(R.string.status_not_paired)
            return
        }
        if (store.paused) {
            status.text = getString(R.string.status_paused)
            return
        }
        status.text = getString(R.string.status_checking)
        val (url, token) = store.serverUrl to store.token()
        io.execute {
            val r = Api.checkAuth(url, token ?: "")
            runOnUiThread {
                status.text = when {
                    r.isFailure -> getString(R.string.status_offline)
                    r.getOrNull() == true -> getString(R.string.status_connected, url)
                    else -> getString(R.string.status_rejected)
                }
            }
        }
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}
