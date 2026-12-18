package com.clipsync.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class PairingUriTest {
    private val key = ByteArray(32) { 7 }
    private val keyB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(key)

    @Test
    fun parsesWhatTheMacAgentProduces() {
        val p = PairingUri.parse("clipsync://pair?s=https%3A%2F%2Fclipboard.joinlab.uz&c=abc_DEF-123&k=$keyB64")
        assertEquals("https://clipboard.joinlab.uz", p.serverUrl)
        assertEquals("abc_DEF-123", p.code)
        assertArrayEquals(key, p.key)
    }

    @Test
    fun rejectsForeignAndBrokenQrCodes() {
        assertThrows(IllegalArgumentException::class.java) { PairingUri.parse("https://example.com") }
        assertThrows(IllegalArgumentException::class.java) { PairingUri.parse("clipsync://pair?s=https%3A%2F%2Fx.y&c=a") }
        assertThrows(IllegalArgumentException::class.java) { PairingUri.parse("clipsync://pair?s=https%3A%2F%2Fx.y&c=a&k=c2hvcnQ") }
        assertThrows(IllegalArgumentException::class.java) { PairingUri.parse("clipsync://pair?s=http%3A%2F%2Fevil.example&c=a&k=$keyB64") }
    }

    @Test
    fun urlRules() {
        assertEquals("https://a.b", UrlRules.normalize(" https://a.b/ "))
        assertEquals("http://10.0.2.2:8080", UrlRules.normalize("http://10.0.2.2:8080"))
        assertThrows(IllegalArgumentException::class.java) { UrlRules.normalize("http://a.b") }
        assertThrows(IllegalArgumentException::class.java) { UrlRules.normalize("a.b") }
    }
}
