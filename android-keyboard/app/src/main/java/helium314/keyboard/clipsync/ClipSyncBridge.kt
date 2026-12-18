// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.clipsync

import android.content.ClipData
import android.content.Context
import com.clipsync.core.ClipMarker
import com.clipsync.core.ClipPolicy
import com.clipsync.core.Sender
import com.clipsync.core.Store
import helium314.keyboard.compat.ClipboardManagerCompat
import helium314.keyboard.latin.settings.SettingsValues

/**
 * ClipSync hook: called on every primary-clip change while this keyboard is the active input method.
 * Only what was COPIED is looked at; text typed on the keyboard never reaches this code, and nothing here logs content.
 */
object ClipSyncBridge {
    private val dedupe = ClipPolicy.Deduper()

    fun onPrimaryClipChanged(context: Context, clip: ClipData?, settings: SettingsValues?) {
        val store = Store(context)
        if (!store.keyboardAutoSend) return // off by default; do not even look at the clipboard

        val description = clip?.description
        if (clip != null && description?.hasMimeType("image/*") == true && clip.itemCount > 0 && clip.getItemAt(0).uri != null) {
            sendImage(context, clip, settings)
            return
        }
        val isText = description?.hasMimeType("text/*") == true && clip.itemCount > 0
        val text = if (isText) runCatching { clip.getItemAt(0)?.coerceToText(context)?.toString() }.getOrNull() else null

        val decision = ClipPolicy.decide(
            ClipPolicy.Input(
                featureEnabled = true,
                paused = store.paused,
                paired = store.isPaired(),
                incognito = settings?.mIncognitoModeEnabled == true,
                passwordField = settings?.mInputAttributes?.mIsPasswordField == true,
                sensitiveClip = ClipboardManagerCompat.getClipSensitivity(description) == true,
                // a clip the phone app just received from the Mac: sending it back would loop forever
                receivedFromMac = ClipMarker.isMarked(description),
                isText = isText,
                text = text,
            )
        )
        if (decision != ClipPolicy.Decision.SEND || text == null) return
        if (dedupe.isDuplicate(text)) return
        Sender.send(context, text) // encrypts, queues (offline-safe) and delivers via WorkManager
    }

    private val imageDedupe = ClipPolicy.Deduper()
    private val imageWorker = java.util.concurrent.Executors.newSingleThreadExecutor()

    /** A copied image: same privacy rules as text, then compress + encrypt + queue off the main thread. */
    private fun sendImage(context: Context, clip: ClipData, settings: SettingsValues?) {
        val store = Store(context)
        val description = clip.description
        val decision = ClipPolicy.decide(
            ClipPolicy.Input(
                featureEnabled = true, paused = store.paused, paired = store.isPaired(),
                incognito = settings?.mIncognitoModeEnabled == true,
                passwordField = settings?.mInputAttributes?.mIsPasswordField == true,
                sensitiveClip = ClipboardManagerCompat.getClipSensitivity(description) == true,
                receivedFromMac = ClipMarker.isMarked(description),
                isText = true, text = "image", // only the privacy rules matter here
            )
        )
        val uri = clip.getItemAt(0).uri ?: return
        if (decision != ClipPolicy.Decision.SEND || imageDedupe.isDuplicate(uri.toString())) return
        val app = context.applicationContext
        imageWorker.execute { Sender.sendImage(app, uri) }
    }
}
