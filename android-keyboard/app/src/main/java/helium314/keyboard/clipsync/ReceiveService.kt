// SPDX-License-Identifier: GPL-3.0-only
package helium314.keyboard.clipsync

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import com.clipsync.core.ClipMarker
import com.clipsync.core.LanClient
import com.clipsync.core.LanDiscovery
import com.clipsync.core.LanHub
import com.clipsync.core.Receiver
import com.clipsync.core.Store
import helium314.keyboard.latin.R

/**
 * Mac → phone: keeps one WebSocket open (foreground service, so Android does not kill it) and puts every clip
 * from the Mac on this phone's clipboard. Only runs while the user has switched it on.
 */
class ReceiveService : Service() {
    private var receiver: Receiver? = null
    private var lan: LanClient? = null
    private var lanDiscovery: LanDiscovery? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val main = Handler(Looper.getMainLooper())

    override fun onBind(intent: Intent?): IBinder? = null

    private var lastText = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_REPOST) {
            // the notification was swiped away (Android 14+ lets people dismiss foreground notifications): put it back
            // without restarting the receiver
            update(lastText.ifEmpty { getString(R.string.clipsync_recv_connecting) })
            return START_STICKY
        }
        val store = Store(this)
        startForeground(NOTIFICATION_ID, notification(getString(R.string.clipsync_recv_connecting)))
        val key = store.key()
        val accountKey = store.accountKey()
        val token = store.token()
        if (!store.isPaired() || !store.receiveEnabled || key == null || accountKey == null || token == null) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (store.lanSync && store.lastVerified == 0L) store.lastVerified = System.currentTimeMillis() // switching it on starts the clock
        stopLan()
        receiver?.stop()
        receiver = Receiver(
            serverUrl = store.serverUrl,
            token = token,
            key = key,
            accountKey = accountKey,
            maxBytes = store.maxKb * 1024,
            // events of a receiver whose session was replaced (sign-out, another account) are ignored
            onClip = { _, text -> main.post { if (store.token() == token) putOnClipboard(store, text) } },
            onState = { state -> main.post { if (store.token() == token) onState(store, state) } },
            onImage = { id, meta, bytes -> main.post { if (store.token() == token) putImageOnClipboard(store, id, meta, bytes) } },
            // writing a file (up to 25 MB) happens on the receiver's thread; only the clipboard call needs the main thread
            onFile = { _, meta, bytes -> if (store.token() == token && !store.paused) saveFile(store, meta, bytes) },
        ).also { if (store.lanSync) it.startDirectOnly() else it.start() }
        // not confirmed by the server for 24 hours: no direct sync until it is (the account check keeps trying)
        if (store.lanSync && store.directExpired()) update(getString(R.string.clipsync_lan_paused)) else startLan(store, key, token)
        watchNetwork()
        return START_STICKY
    }

    /**
     * Also talk to the Macs on this Wi-Fi directly, without the server on the path. Only while the user has turned it on;
     * the server connection above stays, for sign-in, files and when no Mac is on this network.
     */
    private fun startLan(store: Store, key: ByteArray, token: String) {
        if (!store.lanSync) return
        val rec = receiver ?: return
        val client = LanClient(
            groupKey = key,
            onClip = { id, payload, apply, peer -> if (store.token() == token) rec.deliverFromLan(id, payload, apply, peer) },
            onPeers = { n -> main.post { if (store.token() == token) update(getString(R.string.clipsync_lan_direct)) } },
        )
        lan = client
        LanHub.client = client
        rec.lanFetch = { peer, blobId, max -> client.fetchBlob(peer, blobId, max) }
        lanDiscovery = LanDiscovery(this, key) { host, port -> client.connect(host, port) }.also { it.start() }
        update(getString(R.string.clipsync_lan_direct))
    }

    private fun stopLan() {
        lanDiscovery?.stop()
        lanDiscovery = null
        if (LanHub.client === lan) LanHub.client = null
        receiver?.lanFetch = null
        lan?.stop()
        lan = null
    }

    private fun putOnClipboard(store: Store, text: String) {
        if (store.paused) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        // marked, so the keyboard does not send it back to the Mac
        cm.setPrimaryClip(ClipMarker.newMarkedClip(text))
        store.lastResult = getString(R.string.clipsync_recv_last_received)
    }

    /**
     * A received file: kept in the cache for pasting (a content URI the pasting app may read) and also saved in
     * Downloads/ClipSync on Android 10+. The name from the network is sanitised first; nothing is ever opened.
     */
    private fun saveFile(store: Store, meta: com.clipsync.core.Blob.FileMeta, bytes: ByteArray) {
        val name = com.clipsync.core.FileNames.safe(meta.name)
        val root = java.io.File(cacheDir, "clipsync-files").apply { mkdirs() }
        root.listFiles()?.sortedByDescending { it.lastModified() }?.drop(8)?.forEach { it.deleteRecursively() }
        val dir = java.io.File(root, java.util.UUID.randomUUID().toString()).apply { mkdirs() } // a name made here; the file keeps its real name inside
        val file = java.io.File(dir, name)
        file.writeBytes(bytes)
        val saved = if (android.os.Build.VERSION.SDK_INT >= 29) saveToDownloads(name, meta.mime, bytes) else false
        val uri = androidx.core.content.FileProvider.getUriForFile(this, "$packageName.clipsync.files", file)
        main.post {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipMarker.newMarkedFileClip(contentResolver, uri))
            store.lastResult = getString(R.string.clipsync_recv_last_received)
            android.widget.Toast.makeText(this, if (saved) getString(R.string.clipsync_file_saved, name) else getString(R.string.clipsync_file_received, name), android.widget.Toast.LENGTH_LONG).show()
        }
    }

    @android.annotation.SuppressLint("InlinedApi")
    private fun saveToDownloads(name: String, mime: String, bytes: ByteArray): Boolean = try {
        val values = android.content.ContentValues().apply {
            put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, name) // the store makes it unique ("name (1).pdf")
            // the type comes from the sanitised name, never from the network
            val ext = name.substringAfterLast('.', "").lowercase()
            put(android.provider.MediaStore.MediaColumns.MIME_TYPE,
                android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream")
            put(android.provider.MediaStore.MediaColumns.RELATIVE_PATH, "Download/ClipSync")
        }
        val uri = contentResolver.insert(android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
        if (uri == null) false else {
            contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
            true
        }
    } catch (e: Exception) {
        false
    }

    /** The image goes to a cache file; the clipboard gets a content URI that the pasting app is allowed to read. */
    private fun putImageOnClipboard(store: Store, id: String, meta: com.clipsync.core.Blob.ImageMeta, bytes: ByteArray) {
        if (store.paused) return
        val dir = java.io.File(cacheDir, "clipsync-images").apply { mkdirs() }
        // keep only the latest few: received images are not an archive
        dir.listFiles()?.sortedByDescending { it.lastModified() }?.drop(8)?.forEach { it.delete() }
        val pasteable = com.clipsync.core.Images.forClipboard(bytes, meta) // WebP -> PNG: Telegram pastes WebP as a sticker
        val file = java.io.File(dir, "${java.util.UUID.randomUUID()}.${pasteable.ext}") // a name made here, nothing from the network
        file.writeBytes(pasteable.bytes)
        val uri = androidx.core.content.FileProvider.getUriForFile(this, "$packageName.clipsync.files", file)
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipMarker.newMarkedImageClip(contentResolver, uri))
        store.lastResult = getString(R.string.clipsync_recv_last_received)
    }

    private fun onState(store: Store, state: Receiver.State) {
        when (state) {
            Receiver.State.Connecting -> update(getString(R.string.clipsync_recv_connecting))
            Receiver.State.Connected -> update(getString(R.string.clipsync_recv_connected))
            is Receiver.State.Reconnecting -> update(getString(R.string.clipsync_recv_reconnecting))
            is Receiver.State.Notice -> store.lastResult = state.message
            Receiver.State.Verified -> {
                val wasPaused = store.lanSync && lan == null && store.directExpired()
                store.lastVerified = System.currentTimeMillis()
                if (wasPaused) onStartCommand(null, 0, 0) // the server answered: start direct sync again
            }
            Receiver.State.CheckFailed -> if (store.lanSync && lan != null && store.directExpired()) {
                stopLan()
                update(getString(R.string.clipsync_lan_paused))
                store.lastResult = getString(R.string.clipsync_lan_paused)
            }
            is Receiver.State.KeyChanged -> {
                // this phone was moved to another group (from the web page): take its key and reconnect
                store.updateGroup(state.key, state.groupId, state.groupName)
                store.lastResult = "Group: ${state.groupName}"
                onStartCommand(null, 0, 0)
            }
            Receiver.State.AuthFailed -> {
                store.authFailed = true
                store.receiveEnabled = false
                store.lastResult = getString(com.clipsync.core.R.string.result_unauthorized)
                stopSelf()
            }
        }
    }

    private fun watchNetwork() {
        if (networkCallback != null) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                receiver?.reconnectNow() // do not wait for the backoff timer when the network is back
            }
        }
        cm.registerDefaultNetworkCallback(cb)
        networkCallback = cb
    }

    override fun onDestroy() {
        stopLan()
        receiver?.stop()
        receiver = null
        networkCallback?.let { (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(it) }
        networkCallback = null
        super.onDestroy()
    }

    private fun update(text: String) {
        lastText = text
        (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(NOTIFICATION_ID, notification(text))
    }

    private fun notification(text: String): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.clipsync_recv_channel), NotificationManager.IMPORTANCE_MIN)
        )
        val open = PendingIntent.getActivity(this, 0, Intent(this, ClipSyncActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_clipsync_tile)
            .setContentTitle(getString(R.string.clipsync_title))
            .setContentText(text)
            .setContentIntent(open)
            // works with any keyboard: Android lets the app that has focus read the clipboard, so the button opens a
            // transparent screen that reads it once and sends it (the same screen the Quick Settings tile uses)
            .addAction(
                Notification.Action.Builder(
                    null, getString(R.string.clipsync_send_clipboard),
                    PendingIntent.getActivity(this, 1, Intent(this, ClipboardSendActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
                ).build()
            )
            .setOngoing(true)
            // like a music player or a taxi ride: it stays while the service runs
            .setDeleteIntent(PendingIntent.getService(this, 2, Intent(this, ReceiveService::class.java).setAction(ACTION_REPOST), PendingIntent.FLAG_IMMUTABLE))
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "clipsync_receive"
        private const val ACTION_REPOST = "helium314.keyboard.clipsync.REPOST_NOTIFICATION"
        private const val NOTIFICATION_ID = 1

        fun start(context: Context) {
            context.startForegroundService(Intent(context, ReceiveService::class.java))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, ReceiveService::class.java))
        }
    }
}

/** Brings the receiving service back after a reboot or an app update, if the user had it on. */
class BootReceiver : android.content.BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val store = Store(context)
        if (store.receiveEnabled && store.isPaired()) ReceiveService.start(context)
    }
}
