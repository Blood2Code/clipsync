package com.clipsync.core

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File

/** The password -> keys derivation must reproduce the shared vectors byte for byte (same as web and Mac). */
class AccountTest {
    private val v = JSONObject(File("../tests/vectors/account.json").readText())
    private val salt = v.getString("saltBase64Url")

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test
    fun reproducesEverySharedVector() {
        val arr = v.getJSONArray("vectors")
        for (i in 0 until arr.length()) {
            val c = arr.getJSONObject(i)
            val d = Account.derive(c.getString("password"), salt)
            val name = c.getString("name")
            assertEquals("$name master key", c.getString("masterKeyHex"), hex(d.masterKey))
            assertEquals("$name auth key", c.getString("authKey"), d.authKey)
            assertEquals("$name kek", c.getString("kekHex"), hex(d.kek))
            assertEquals("$name account key", v.getString("accountKeyHex"), hex(Account.unwrapKey(d.kek, c.getString("wrappedAccountKey"))))
        }
    }

    @Test
    fun unwrapsTheSharedGroupKey() {
        val group = Account.unwrapKey(hex(v.getString("accountKeyHex")), v.getString("wrappedGroupKey"))
        assertEquals(v.getString("groupKeyHex"), hex(group))
    }

    @Test
    fun wrongPasswordCannotUnwrap() {
        val d = Account.derive("not the password at all", salt)
        val wrapped = v.getJSONArray("vectors").getJSONObject(0).getString("wrappedAccountKey")
        assertThrows(Crypto.CryptoException::class.java) { Account.unwrapKey(d.kek, wrapped) }
    }

    @Test
    fun composedAndDecomposedPasswordsMatch() {
        assertEquals(Account.derive("café ①", salt).authKey, Account.derive("café 1", salt).authKey)
    }

    @Test
    fun wrapRoundTripUsesFreshNonces() {
        val wrapper = ByteArray(32) { 9 }
        val key = ByteArray(32) { 3 }
        val a = Account.wrapKey(wrapper, key)
        assertNotEquals(a, Account.wrapKey(wrapper, key))
        assertArrayEquals(key, Account.unwrapKey(wrapper, a))
    }

    @Test
    fun refusesWeakOrAbsurdServerParameters() {
        assertThrows(IllegalArgumentException::class.java) { Account.Kdf(1024, 1, 1).check() }
        assertThrows(IllegalArgumentException::class.java) { Account.Kdf(8_000_000, 3, 1).check() }
        Account.Kdf(65536, 3, 1).check()
    }
}
