package com.clipsync.core

/**
 * Decides whether a clipboard change may be sent to the Mac. Pure logic, no Android types, so it is unit tested.
 * Used by the keyboard, which sees every clipboard change while it is the active input method.
 */
object ClipPolicy {
    enum class Decision { SEND, FEATURE_OFF, PAUSED, NOT_PAIRED, INCOGNITO, PASSWORD_FIELD, SENSITIVE_CLIP, RECEIVED_FROM_MAC, NOT_TEXT, EMPTY, DUPLICATE }

    data class Input(
        val featureEnabled: Boolean,
        val paused: Boolean,
        val paired: Boolean,
        val incognito: Boolean,
        /** The text field the keyboard is currently attached to is a password field. */
        val passwordField: Boolean,
        /** The clip carries ClipDescription.EXTRA_IS_SENSITIVE (password managers set it). */
        val sensitiveClip: Boolean,
        /** ClipSync itself put this clip on the clipboard (it came from the Mac): never send it back. */
        val receivedFromMac: Boolean = false,
        val isText: Boolean,
        val text: String?,
    )

    fun decide(i: Input): Decision = when {
        !i.featureEnabled -> Decision.FEATURE_OFF
        i.paused -> Decision.PAUSED
        !i.paired -> Decision.NOT_PAIRED
        i.incognito -> Decision.INCOGNITO
        i.passwordField -> Decision.PASSWORD_FIELD
        i.sensitiveClip -> Decision.SENSITIVE_CLIP
        i.receivedFromMac -> Decision.RECEIVED_FROM_MAC
        !i.isText -> Decision.NOT_TEXT
        i.text.isNullOrEmpty() -> Decision.EMPTY
        else -> Decision.SEND
    }

    /**
     * Some apps and Android versions fire the clipboard listener twice for one copy.
     * The same text within [windowMs] counts as one copy.
     */
    class Deduper(private val windowMs: Long = 2_000, private val now: () -> Long = System::currentTimeMillis) {
        private var lastHash: Int? = null
        private var lastAt = 0L

        @Synchronized
        fun isDuplicate(text: String): Boolean {
            val t = now()
            val h = text.hashCode()
            val dup = lastHash == h && t - lastAt < windowMs
            lastHash = h
            lastAt = t
            return dup
        }
    }
}
