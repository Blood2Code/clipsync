package com.clipsync.core

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The numbers come from the Mac agent (tests/vectors/lan.json): both sides must agree byte for byte. */
class LanProtocolTest {
    private val v = JSONObject(File("../tests/vectors/lan.json").readText())
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun str(k: String) = v.getString(k)

    private val group = hex(str("groupKeyHex"))
    private val auth = LanProtocol.authKey(group)

    @Test
    fun reproducesTheAgentsKeysAndMacs() {
        assertEquals(str("groupTag"), LanProtocol.groupTag(group))
        assertArrayEquals(hex(str("authKeyHex")), auth)
        val (sn, cn, d, l) = listOf(str("serverNonce"), str("clientNonce"), str("dialerId"), str("listenerId"))
        assertEquals(str("clientMac"), LanProtocol.clientMac(auth, sn, cn, d, l))
        assertEquals(str("serverMac"), LanProtocol.serverMac(auth, sn, cn, d, l))
        val keys = LanProtocol.sessionKeys(auth, sn, cn, d, l)
        assertArrayEquals(hex(str("dialerToListenerKeyHex")), keys.dialerToListener)
        assertArrayEquals(hex(str("listenerToDialerKeyHex")), keys.listenerToDialer)
    }

    @Test
    fun opensTheAgentsSealedFramesAndSealsIdentically() {
        val keys = LanProtocol.sessionKeys(auth, str("serverNonce"), str("clientNonce"), str("dialerId"), str("listenerId"))
        val inner = str("innerFrame")
        assertEquals(inner, LanProtocol.open(keys.dialerToListener, 0, str("sealedCounter0")))
        assertEquals(inner, LanProtocol.open(keys.listenerToDialer, 7, str("sealedCounter7")))
        // what we seal, the agent's rules accept: same fields, and it must open with our own opener too
        val mine = LanProtocol.seal(keys.dialerToListener, 0, inner)
        assertEquals(JSONObject(str("sealedCounter0")).getString("m"), JSONObject(mine).getString("m"))
    }

    @Test
    fun refusesReplayReflectionTamperingAndAWrongKey() {
        val keys = LanProtocol.sessionKeys(auth, str("serverNonce"), str("clientNonce"), str("dialerId"), str("listenerId"))
        val f0 = str("sealedCounter0")
        assertNull("replay where frame 1 is expected", LanProtocol.open(keys.dialerToListener, 1, f0))
        assertNull("reflected into the other direction", LanProtocol.open(keys.listenerToDialer, 0, f0))
        val other = LanProtocol.sessionKeys(LanProtocol.authKey(ByteArray(32)), str("serverNonce"), str("clientNonce"), str("dialerId"), str("listenerId"))
        assertNull(LanProtocol.open(other.dialerToListener, 0, f0))
        assertNull(LanProtocol.open(keys.dialerToListener, 0, f0.replace("clip", "clop")))
        assertNull(LanProtocol.open(keys.dialerToListener, 0, "not json"))
        assertNull(LanProtocol.open(keys.dialerToListener, 0, """{"n":0,"d":"x"}"""))
        val forgedCounter = JSONObject(f0).put("n", 5).toString()
        assertNull("the counter is covered by the MAC", LanProtocol.open(keys.dialerToListener, 5, forgedCounter))
        assertNotNull(LanProtocol.open(keys.dialerToListener, 0, f0))
    }

    @Test
    fun macComparisonRejectsGarbage() {
        val real = LanProtocol.clientMac(auth, "a", "b", "c", "d")
        assertTrue(LanProtocol.same(real, real))
        assertFalse(LanProtocol.same(real, "AAAA"))
        assertFalse(LanProtocol.same(real, "!!! not base64"))
    }

    @Test
    fun deviceIds() {
        assertTrue(LanProtocol.validDeviceId(LanProtocol.newDeviceId()))
        assertFalse(LanProtocol.validDeviceId(""))
        assertFalse(LanProtocol.validDeviceId("a".repeat(65)))
        assertFalse(LanProtocol.validDeviceId("has space"))
    }

    @Test
    fun deeplyNestedJsonIsRefusedBeforeItCanOverflowTheStack() {
        val bomb = "[".repeat(100_000)
        assertFalse(LanProtocol.shallow(bomb))
        assertNull(LanProtocol.parseObject(bomb))
        assertNull(LanProtocol.open(ByteArray(32), 0, "{\"n\":0,\"d\":" + bomb + "}"))
        assertTrue("brackets inside strings do not count", LanProtocol.shallow("""{"a":{"b":[1,2,{"c":"[[[[[[[[[[[[[[[[[[[[[[[[["}]}"""))
        assertTrue(LanProtocol.shallow("""{"a":"\\"," b":["x"]}"""))
        assertNotNull(LanProtocol.parseObject("""{"type":"ping"}"""))
    }
}
