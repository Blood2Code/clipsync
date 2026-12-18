package com.clipsync.core

import android.content.Context

/** Sign-in and key resolution. The password is turned into keys here and never sent anywhere. */
object Session {
    class SignedIn(
        val token: String,
        val accountKey: ByteArray,
        val groupKey: ByteArray,
        val groupId: String,
        val groupName: String,
        val username: String,
    )

    /**
     * Password login: salt -> Argon2id -> login -> unwrap the account key and this device's group key.
     * Blocking and slow (about a second or two): call it off the main thread.
     * @throws Api.ApiException with a message that is safe to show
     */
    fun signIn(server: String, username: String, password: String, deviceName: String): SignedIn {
        val pre = Api.prelogin(server, username)
        val derived = try {
            Account.derive(password, pre.salt, pre.kdf)
        } catch (e: IllegalArgumentException) {
            throw Api.ApiException(e.message ?: "Could not hash the password")
        }
        val login = Api.login(server, username, derived.authKey, deviceName)
        val me = Api.me(server, login.token)
        val accountKey = unwrap(derived.kek, me.wrappedAccountKey, "Could not unlock your keys with this password")
        val groupKey = unwrap(accountKey, me.wrappedGroupKey, "Could not unlock this device's group")
        return SignedIn(login.token, accountKey, groupKey, me.groupId, me.groupName, me.username)
    }

    /** Pairing by QR: the code gives a token, the QR's key is the account key, the group key comes from the server. */
    fun pair(qr: PairingUri, deviceName: String): SignedIn {
        val claim = Api.claim(qr.serverUrl, qr.code, deviceName)
        val me = Api.me(qr.serverUrl, claim.token)
        val groupKey = unwrap(qr.key, me.wrappedGroupKey, "This QR does not match your account")
        return SignedIn(claim.token, qr.key, groupKey, me.groupId, me.groupName, me.username)
    }

    fun save(store: Store, server: String, s: SignedIn) {
        store.savePairing(server, s.token, s.accountKey, s.groupKey, s.groupId, s.groupName)
        store.username = s.username
    }

    /**
     * Fetches the key of the group this device is in now and stores it if it changed (the device may have been
     * moved to another group from the web page). @return true if the key changed.
     */
    fun refreshGroup(context: Context): Boolean {
        val store = Store(context)
        val token = store.token() ?: return false
        val accountKey = store.accountKey() ?: return false
        val me = Api.me(store.serverUrl, token)
        val fresh = Account.unwrapKey(accountKey, me.wrappedGroupKey)
        if (fresh.contentEquals(store.key())) {
            if (store.groupName != me.groupName) store.groupName = me.groupName
            return false
        }
        store.updateGroup(fresh, me.groupId, me.groupName)
        return true
    }

    private fun unwrap(wrapper: ByteArray, wrapped: String, failure: String): ByteArray = try {
        Account.unwrapKey(wrapper, wrapped)
    } catch (e: Crypto.CryptoException) {
        throw Api.ApiException(failure)
    }
}
