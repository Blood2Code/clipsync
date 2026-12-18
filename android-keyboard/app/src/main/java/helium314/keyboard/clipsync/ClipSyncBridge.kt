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
}
