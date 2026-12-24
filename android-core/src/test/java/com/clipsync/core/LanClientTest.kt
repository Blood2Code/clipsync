package com.clipsync.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LanClientTest {
    private fun ago(seconds: Long) = java.time.Instant.now().minusSeconds(seconds).toString()

    @Test
    fun timesMustBeReal() {
        assertTrue(LanClient.plausible(ago(0)))
        assertTrue(LanClient.plausible(ago(23 * 3600)))
        assertFalse("older than the server keeps clips", LanClient.plausible(ago(25 * 3600)))
        assertFalse("from the future", LanClient.plausible(ago(-3600)))
        assertFalse(LanClient.plausible("soon"))
        assertFalse(LanClient.plausible(""))
        assertTrue(LanClient.plausible("${java.time.OffsetDateTime.now(java.time.ZoneOffset.ofHours(5))}"))
    }

    @Test
    fun onlyAVeryRecentClipIsFresh() {
        assertTrue(LanClient.fresh(ago(10)))
        assertFalse(LanClient.fresh(ago(120)))
        assertFalse(LanClient.fresh("nonsense"))
    }
}
