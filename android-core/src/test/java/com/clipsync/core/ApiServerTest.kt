package com.clipsync.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeNotNull
import org.junit.Test
import java.time.Instant
import java.util.UUID

/**
 * Talks to a real ClipSync server. Skipped unless CLIPSYNC_E2E_SERVER is set (registration must be enabled):
 *   CLIPSYNC_E2E_SERVER=https://clipboard.joinlab.uz gradle :clipsync-core:testDebugUnitTest
 */
class ApiServerTest {
    private val server: String? = System.getenv("CLIPSYNC_E2E_SERVER")

    @Test
    fun passwordLoginAndQrPairingGiveTheSameKeyAndTheClipsRoundTrip() {
        assumeNotNull(server)
        val server = server!!
        val t = ServerTestSupport(server)
        val acc = t.register("and")
        val mac = acc.first

        // the phone signs in with the password alone and gets the same group key as the Mac
        val phone = Session.signIn(server, acc.username, acc.password, "Pixel password")
        assertTrue(mac.groupKey.contentEquals(phone.groupKey))
        assertTrue(mac.accountKey.contentEquals(phone.accountKey))

        // a second phone pairs by QR: one-time code + the account key, exactly what the QR carries
        val code = JSONObject(t.call("POST", "/api/pair/start", mac.token, null).second).getString("code")
        val qr = "clipsync://pair?s=${java.net.URLEncoder.encode(server, "UTF-8")}&c=$code&k=" +
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(mac.accountKey)
        val paired = Session.pair(PairingUri.parse(qr), "Pixel qr")
        assertTrue(mac.groupKey.contentEquals(paired.groupKey))
        assertEquals(mac.groupId, paired.groupId)
        assertTrue("one-time code cannot be reused", runCatching { Api.claim(server, code, "again") }.isFailure)

        // phone -> Mac, encrypted
        val text = "Salom Mac! o'g'il 日本語 🚀"
        val id = UUID.randomUUID().toString()
        assertEquals(Api.ClipResult.Sent, Api.postClip(server, phone.token, id, Crypto.encrypt(phone.groupKey, text), Instant.now().toString(), phone.groupId))
        assertEquals(Api.ClipResult.Duplicate, Api.postClip(server, phone.token, id, Crypto.encrypt(phone.groupKey, text), Instant.now().toString(), phone.groupId))
        val clips = JSONArray(t.call("GET", "/api/clips", mac.token, null).second)
        assertEquals(1, clips.length())
        assertEquals(text, Crypto.decrypt(mac.groupKey, clips.getJSONObject(0).getString("payload")))

        // wrong password: refused, nothing unlocked
        assertTrue(runCatching { Session.signIn(server, acc.username, "not the password at all", "x") }.isFailure)

        // oversized clip -> permanent rejection with the server's message
        val huge = Api.postClip(server, phone.token, UUID.randomUUID().toString(), "A".repeat(1_100_000), Instant.now().toString())
        assertTrue(huge.toString(), huge is Api.ClipResult.Rejected)

        // revoked device -> Unauthorized
        t.call("DELETE", "/api/devices/${t.deviceIdByName(mac.token, "Pixel password")}", mac.token, null)
        assertEquals(Api.ClipResult.Unauthorized, Api.postClip(server, phone.token, UUID.randomUUID().toString(), Crypto.encrypt(mac.groupKey, "x"), Instant.now().toString()))
    }

    @Test
    fun aClipEncryptedForTheOldGroupIsRefusedAndTheKeyCanBeRefreshed() {
        assumeNotNull(server)
        val server = server!!
        val t = ServerTestSupport(server)
        val acc = t.register("stale")
        val phone = Session.signIn(server, acc.username, acc.password, "Pixel stale")
        val (workId, workKey) = t.newGroup(acc.first.token, acc.first.accountKey, "Work")
        t.moveDevice(acc.first.token, t.deviceIdByName(acc.first.token, "Pixel stale"), workId)

        // the phone still holds the old key and group id: the server says so instead of storing an unreadable clip
        val stale = Api.postClip(server, phone.token, UUID.randomUUID().toString(), Crypto.encrypt(phone.groupKey, "x"), Instant.now().toString(), phone.groupId)
        assertEquals(Api.ClipResult.WrongGroup, stale)

        // refreshing takes the new group's key
        val me = Api.me(server, phone.token)
        assertEquals(workId, me.groupId)
        assertTrue(workKey.contentEquals(Account.unwrapKey(phone.accountKey, me.wrappedGroupKey)))
    }

    @Test
    fun encryptedImageBlobTravelsAsRawBytesAndIsBoundToItsId() {
        assumeNotNull(server)
        val server = server!!
        val t = ServerTestSupport(server)
        val acc = t.register("blob")
        val phone = Session.signIn(server, acc.username, acc.password, "Pixel blob")
        val other = Session.signIn(server, acc.username, acc.password, "Pixel other")

        val image = ByteArray(300_000) { (it * 31 % 251).toByte() }
        val blobId = UUID.randomUUID().toString()
        val file = java.io.File.createTempFile("blob", ".bin").apply { deleteOnExit() }
        file.writeBytes(Blob.seal(phone.groupKey, blobId, image))

        assertEquals(Api.ClipResult.Sent, Api.putBlob(server, phone.token, blobId, file))
        assertEquals(Api.ClipResult.Duplicate, Api.putBlob(server, phone.token, blobId, file)) // retry after a lost response

        val downloaded = Api.getBlob(server, other.token, blobId, Blob.maxBlobBytes(image.size.toLong()))
        assertEquals(file.length(), downloaded.size.toLong())
        org.junit.Assert.assertArrayEquals(image, Blob.open(other.groupKey, blobId, downloaded))
        // announced under another id: authentication fails
        assertTrue(runCatching { Blob.open(other.groupKey, UUID.randomUUID().toString(), downloaded) }.isFailure)
        // a download limit smaller than the blob is refused
        assertTrue(runCatching { Api.getBlob(server, other.token, blobId, 1000) }.isFailure)
        // revoked device -> unauthorized
        t.call("DELETE", "/api/devices/${t.deviceIdByName(acc.first.token, "Pixel other")}", acc.first.token, null)
        assertEquals("unauthorized", runCatching { Api.getBlob(server, other.token, blobId, 400_000) }.exceptionOrNull()?.message)
    }
}
