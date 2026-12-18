// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.clipsync

import com.clipsync.core.SendOutcome
import com.clipsync.core.Sender
import android.app.Activity
import helium314.keyboard.latin.R
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.widget.Toast

private fun Activity.report(outcome: SendOutcome) {
    val msg = when (outcome) {
        SendOutcome.Queued -> getString(R.string.clipsync_toast_sent)
        is SendOutcome.Rejected -> outcome.reason
    }
    Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
}

/** Text selection menu: "Macga yuborish" (ACTION_PROCESS_TEXT). Invisible, sends and closes. */
class ProcessTextActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val text = intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString().orEmpty()
        report(Sender.send(this, text))
        finish()
    }
}

/** Share sheet entry (ACTION_SEND: text, an image, or any file). */
class ShareActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uri = streamUri()
        if (uri == null) {
            val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString().orEmpty()
            report(Sender.send(this, text))
            finish()
            return
        }
        // reading, compressing and encrypting takes a moment: not on the main thread
        Toast.makeText(this, getString(R.string.clipsync_image_preparing), Toast.LENGTH_SHORT).show()
        val isImage = (intent.type ?: contentResolver.getType(uri))?.startsWith("image/") == true
        Thread {
            val outcome = if (isImage) Sender.sendImage(this, uri) else Sender.sendFile(this, uri)
            runOnUiThread { report(outcome); finish() }
        }.start()
    }

    @Suppress("DEPRECATION")
    private fun streamUri(): android.net.Uri? =
        if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, android.net.Uri::class.java)
        else intent.getParcelableExtra(Intent.EXTRA_STREAM) as? android.net.Uri
}

/**
 * Opened by the Quick Settings tile (and the "send clipboard" button). Android 10+ only lets the app that
 * has input focus read the clipboard, so we wait until the window has focus, read once and close.
 */
class ClipboardSendActivity : Activity() {
    private var done = false

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus || done) return
        done = true
        val clip = (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).primaryClip
        val itemUri = clip?.takeIf { it.itemCount > 0 && !it.description.hasMimeType("text/*") }?.getItemAt(0)?.uri
        if (itemUri != null && !isSensitive(clip.description)) {
            Toast.makeText(this, getString(R.string.clipsync_image_preparing), Toast.LENGTH_SHORT).show()
            val isImage = clip.description.hasMimeType("image/*")
            Thread {
                val outcome = if (isImage) Sender.sendImage(this, itemUri) else Sender.sendFile(this, itemUri)
                runOnUiThread { report(outcome); finish() }
            }.start()
            return
        }
        report(readAndSend())
        finish()
    }

    private fun readAndSend(): SendOutcome {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip: ClipData? = cm.primaryClip
        if (clip == null || clip.itemCount == 0) return SendOutcome.Rejected(getString(R.string.clipsync_err_clipboard_empty))
        if (isSensitive(clip.description)) return SendOutcome.Rejected(getString(R.string.clipsync_err_sensitive))
        val text = clip.getItemAt(0).coerceToText(this)?.toString().orEmpty()
        return Sender.send(this, text)
    }

    private fun isSensitive(d: ClipDescription): Boolean {
        val extras = d.extras ?: return false
        // ClipDescription.EXTRA_IS_SENSITIVE (API 33+); older keyboards use the same hidden key
        return extras.getBoolean("android.content.extra.IS_SENSITIVE", false) ||
            (Build.VERSION.SDK_INT >= 33 && extras.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false))
    }
}
