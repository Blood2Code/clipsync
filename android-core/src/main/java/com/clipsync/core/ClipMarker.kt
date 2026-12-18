package com.clipsync.core

import android.content.ClipData
import android.content.ClipDescription
import android.os.PersistableBundle

/**
 * Marks clips that ClipSync itself put on the clipboard (a clip that arrived from the Mac).
 * The mark travels with the clip, so the keyboard (another app) can recognise it and not send it straight back,
 * which would otherwise bounce the same text between phone and Mac forever.
 */
object ClipMarker {
    const val EXTRA_RECEIVED = "com.clipsync.RECEIVED"

    fun newMarkedClip(text: String): ClipData {
        val clip = ClipData.newPlainText("ClipSync", text)
        clip.description.extras = PersistableBundle().apply { putBoolean(EXTRA_RECEIVED, true) }
        return clip
    }

    /** An image received from another device, shared through [uri] (a FileProvider URI). */
    fun newMarkedImageClip(resolver: android.content.ContentResolver, uri: android.net.Uri): ClipData {
        val clip = ClipData.newUri(resolver, "ClipSync image", uri)
        clip.description.extras = PersistableBundle().apply { putBoolean(EXTRA_RECEIVED, true) }
        return clip
    }

    /** A file received from another device, shared through [uri] (a FileProvider URI). */
    fun newMarkedFileClip(resolver: android.content.ContentResolver, uri: android.net.Uri): ClipData = newMarkedImageClip(resolver, uri)

    fun isMarked(description: ClipDescription?): Boolean =
        description?.extras?.getBoolean(EXTRA_RECEIVED, false) == true
}
