package com.clipsync.core

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import org.json.JSONObject
import java.time.Instant
import java.util.UUID
import java.util.concurrent.TimeUnit

sealed interface SendOutcome {
    data object Queued : SendOutcome
    data class Rejected(val reason: String) : SendOutcome
}

object Sender {
    /**
     * Encrypts [text], stores the ciphertext in the offline queue and schedules delivery.
     * Delivery happens as soon as there is a network, so offline copies are not lost.
     */
    fun send(context: Context, text: String): SendOutcome {
        val ctx = context.applicationContext
        val store = Store(ctx)
        if (store.paused) return SendOutcome.Rejected(ctx.getString(R.string.err_paused))
        val key = store.key()
        if (!store.isPaired() || key == null) return SendOutcome.Rejected(ctx.getString(R.string.err_not_paired))
        if (text.isEmpty()) return SendOutcome.Rejected(ctx.getString(R.string.err_empty))
        val bytes = text.toByteArray(Charsets.UTF_8).size
        if (bytes > store.maxKb * 1024) {
            return SendOutcome.Rejected(ctx.getString(R.string.err_too_big, bytes / 1024, store.maxKb))
        }

        val id = UUID.randomUUID().toString()
        val entry = JSONObject()
            .put("id", id)
            .put("payload", Crypto.encrypt(key, text))
            .put("createdAt", Instant.now().toString())
            .put("groupId", store.groupId)
        // "Directly on this network" means nothing goes to the server: only the devices on this network get it
        // (and the ones that connect within the hour, from the catch-up list)
        if (lanOnly(store)) {
            // fail closed: with this mode on, nothing goes to the server, even when direct sync is not running
            if (LanHub.client == null) return SendOutcome.Rejected(NOT_RUNNING)
            LanHub.broadcast(id, entry.getString("payload"), entry.getString("createdAt"))
            return SendOutcome.Queued
        }
        store.queueFile(id).writeText(entry.toString())
        // Macs on this network get it first and even without a server; the server path below dedupes by id on their side.
        // (Text only: an image or file announcement would reach the Mac before its blob is uploaded.)
        LanHub.broadcast(id, entry.getString("payload"), entry.getString("createdAt"))

        val request = OneTimeWorkRequestBuilder<SendWorker>()
            .setInputData(workDataOf("id" to id))
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(ctx).enqueueUniqueWork("clip-$id", ExistingWorkPolicy.KEEP, request)
        // WorkManager may wait several seconds under battery saving, so also try right away. If this succeeds the
        // queue file is gone and the worker finds nothing to do; if not, the worker retries. The server dedupes by id.
        immediate.execute { SendWorker.deliver(ctx, id) }
        return SendOutcome.Queued
    }

    /**
     * Reads the image behind [uri] (call off the main thread), compresses, encrypts it and queues the ciphertext; the
     * worker uploads the bytes as one raw blob and then posts the small encrypted announcement clip.
     */
    fun sendImage(context: Context, uri: android.net.Uri): SendOutcome {
        val ctx = context.applicationContext
        val store = Store(ctx)
        if (store.paused) return SendOutcome.Rejected(ctx.getString(R.string.err_paused))
        val key = store.key()
        if (!store.isPaired() || key == null) return SendOutcome.Rejected(ctx.getString(R.string.err_not_paired))
        val prepared = try {
            Images.prepare(Images.read(ctx, uri))
        } catch (e: Images.ImageException) {
            return SendOutcome.Rejected(e.message ?: "Could not read the image")
        }
        val id = UUID.randomUUID().toString()
        val blobId = UUID.randomUUID().toString()
        val meta = Blob.ImageMeta(blobId, prepared.mime, prepared.w, prepared.h, prepared.bytes.size.toLong(), prepared.thumb, "image/jpeg")
        val sealed = Blob.seal(key, blobId, prepared.bytes)
        val onlyHere = lanOnly(store)
        if (onlyHere && LanHub.client == null) return SendOutcome.Rejected(NOT_RUNNING)
        if (!onlyHere) store.blobFile(id).writeBytes(sealed)
        val entry = JSONObject()
            .put("id", id)
            .put("payload", Crypto.encrypt(key, Blob.encodeImageMeta(meta)))
            .put("createdAt", Instant.now().toString())
            .put("groupId", store.groupId)
            .put("blobId", blobId)
        if (onlyHere) {
            LanHub.offerBlob(blobId, sealed)
            LanHub.broadcast(id, entry.getString("payload"), entry.getString("createdAt"))
            return SendOutcome.Queued
        }
        store.queueFile(id).writeText(entry.toString())
        // Macs on this network fetch the bytes from us; the others get them from the server below
        LanHub.offerBlob(blobId, sealed)
        LanHub.broadcast(id, entry.getString("payload"), entry.getString("createdAt"))
        schedule(ctx, id)
        immediate.execute { SendWorker.deliver(ctx, id) }
        return SendOutcome.Queued
    }

    /** Any file (up to 25 MB), shared the same way as an image: encrypted blob + small announcement, queued for the worker. */
    fun sendFile(context: Context, uri: android.net.Uri): SendOutcome {
        val ctx = context.applicationContext
        val store = Store(ctx)
        if (store.paused) return SendOutcome.Rejected(ctx.getString(R.string.err_paused))
        val key = store.key()
        if (!store.isPaired() || key == null) return SendOutcome.Rejected(ctx.getString(R.string.err_not_paired))
        val (name, mime) = try {
            Images.checkSource(ctx, uri)
            Images.displayName(ctx, uri) to (ctx.contentResolver.getType(uri) ?: "application/octet-stream")
        } catch (e: Exception) {
            return SendOutcome.Rejected((e as? Images.ImageException)?.message ?: "Could not read the file")
        }
        if (lanOnly(store) && LanHub.client == null) return SendOutcome.Rejected(NOT_RUNNING)
        // over 25 MB only a device on this network can take it (the server cannot): up to 50 MB while one is connected
        val onNetwork = LanHub.peerCount() > 0
        val bytes = try {
            Images.readLimited(ctx, uri, if (onNetwork) Blob.MAX_LAN_FILE_BYTES else Blob.MAX_FILE_BYTES, "file")
        } catch (e: Images.ImageException) {
            val hint = if (onNetwork) "" else " (up to 50 MB can be sent to a device on the same network, but none is connected)"
            return SendOutcome.Rejected((e.message ?: "Could not read the file") + hint)
        }
        val id = UUID.randomUUID().toString()
        val blobId = UUID.randomUUID().toString()
        val meta = Blob.FileMeta(blobId, name, mime.take(200), bytes.size.toLong())
        val sealed = Blob.seal(key, blobId, bytes)
        val payload = Crypto.encrypt(key, Blob.encodeFileMeta(meta))
        val createdAt = Instant.now().toString()
        if (bytes.size > Blob.MAX_FILE_BYTES || lanOnly(store)) {
            // too big for the server, or "directly on this network" is on: it exists only here, for devices on this network
            LanHub.offerBlob(blobId, sealed)
            LanHub.broadcast(id, payload, createdAt)
            return SendOutcome.Queued
        }
        store.blobFile(id).writeBytes(sealed)
        val entry = JSONObject()
            .put("id", id)
            .put("payload", payload)
            .put("createdAt", createdAt)
            .put("groupId", store.groupId)
            .put("blobId", blobId)
        store.queueFile(id).writeText(entry.toString())
        LanHub.offerBlob(blobId, sealed)
        LanHub.broadcast(id, payload, createdAt)
        schedule(ctx, id)
        immediate.execute { SendWorker.deliver(ctx, id) }
        return SendOutcome.Queued
    }

    /** "Sync directly on this network" is on and running: nothing is queued for the server. */
    private fun lanOnly(store: Store) = store.lanSync

    private const val NOT_RUNNING = "Direct sync on this network is on but not running, so nothing was sent. Turn on \"Receive from other devices\", or turn direct sync off to use the server."

    private fun schedule(ctx: Context, id: String) {
        val request = OneTimeWorkRequestBuilder<SendWorker>()
            .setInputData(workDataOf("id" to id))
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(ctx).enqueueUniqueWork("clip-$id", ExistingWorkPolicy.KEEP, request)
    }

    private val immediate = java.util.concurrent.Executors.newSingleThreadExecutor()
}

class SendWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    companion object {
        private const val MAX_ATTEMPTS = 20

        /** Uploads the image first (if the entry has one), then posts the clip. The server dedupes both by id, so retries are safe. */
        private fun attempt(store: Store, token: String, id: String, entry: JSONObject): Api.ClipResult {
            val blobId = entry.optString("blobId")
            if (blobId.isNotEmpty()) {
                val blob = store.blobFile(id)
                if (!blob.exists()) return Api.ClipResult.Rejected("The queued image file is gone")
                when (val r = Api.putBlob(store.serverUrl, token, blobId, blob)) {
                    Api.ClipResult.Sent, Api.ClipResult.Duplicate -> {}
                    else -> return r
                }
            }
            return Api.postClip(store.serverUrl, token, id, entry.getString("payload"), entry.getString("createdAt"), entry.optString("groupId").ifEmpty { null })
        }

        /** One delivery attempt right now. @return true if the clip left the queue (sent or refused for good). */
        fun deliver(ctx: Context, id: String): Boolean {
            val store = Store(ctx)
            val file = store.queueFile(id)
            val token = store.token()
            if (!file.exists() || token == null || store.serverUrl.isEmpty()) return false
            val entry = try { JSONObject(file.readText()) } catch (e: Exception) { return false }
            return when (attempt(store, token, id, entry)) {
                Api.ClipResult.Sent, Api.ClipResult.Duplicate -> {
                    store.deleteQueued(id)
                    store.authFailed = false
                    store.lastResult = ctx.getString(R.string.result_sent)
                    true
                }
                else -> false // let the worker handle auth errors, rejections and retries (it owns the messages)
            }
        }
    }

    override suspend fun doWork(): Result {
        val store = Store(applicationContext)
        val id = inputData.getString("id") ?: return Result.failure()
        val file = store.queueFile(id)
        if (!file.exists()) return Result.success()

        val token = store.token()
        if (token == null || store.serverUrl.isEmpty()) {
            store.deleteQueued(id)
            return Result.failure()
        }
        val entry = JSONObject(file.readText())
        // The server only keeps clips for a day; do not deliver stale ones after a very long offline period.
        if (Instant.parse(entry.getString("createdAt")).isBefore(Instant.now().minusSeconds(24 * 3600))) {
            store.deleteQueued(id)
            store.lastResult = applicationContext.getString(R.string.result_expired)
            return Result.failure()
        }

        return when (val r = attempt(store, token, id, entry)) {
            Api.ClipResult.Sent, Api.ClipResult.Duplicate -> {
                store.deleteQueued(id)
                store.authFailed = false
                store.lastResult = applicationContext.getString(R.string.result_sent)
                Result.success()
            }
            Api.ClipResult.WrongGroup -> {
                // moved to another group while this clip waited: it was encrypted with the old key and the plaintext
                // is (deliberately) not kept, so it cannot be re-encrypted. Take the new key for the next copy.
                store.deleteQueued(id)
                runCatching { Session.refreshGroup(applicationContext) }
                store.lastResult = applicationContext.getString(R.string.result_wrong_group)
                Result.failure()
            }
            Api.ClipResult.Unauthorized -> {
                store.deleteQueued(id)
                store.authFailed = true
                store.lastResult = applicationContext.getString(R.string.result_unauthorized)
                Result.failure()
            }
            is Api.ClipResult.Rejected -> {
                store.deleteQueued(id)
                store.lastResult = applicationContext.getString(R.string.result_rejected, r.message)
                Result.failure()
            }
            is Api.ClipResult.Retry -> {
                if (runAttemptCount >= MAX_ATTEMPTS) {
                    store.deleteQueued(id)
                    store.lastResult = applicationContext.getString(R.string.result_gave_up, r.message)
                    return Result.failure()
                }
                store.lastResult = applicationContext.getString(R.string.result_retry, r.message)
                Result.retry()
            }
        }
    }
}
