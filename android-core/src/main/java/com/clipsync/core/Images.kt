package com.clipsync.core

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.util.Base64
import java.io.ByteArrayOutputStream

/** Reading, checking and compressing images. Everything is bounded: a hostile image cannot exhaust memory. */
object Images {
    class ImageException(message: String) : Exception(message)

    class Prepared(val bytes: ByteArray, val mime: String, val w: Int, val h: Int, val thumb: String?)

    private const val MAX_SIDE = 16_384
    private const val MAX_PIXELS = 64_000_000L
    private const val REENCODE_MAX_PIXELS = 16_000_000L
    private const val THUMB_SIDE = 240
    private val MIMES = setOf("image/webp", "image/jpeg", "image/png", "image/gif")

    /**
     * Only `content://` URIs of other apps may be read: never a file path, and never this app's own providers
     * (the clipboard history, received images, gesture data), which another app could point us at.
     */
    fun checkSource(context: Context, uri: Uri) {
        val authority = uri.authority
        if (uri.scheme != "content" || authority == null) throw ImageException("Only shared images can be sent")
        val provider = context.packageManager.resolveContentProvider(authority, 0)
        if (provider == null || provider.packageName == context.packageName) throw ImageException("Only shared images can be sent")
    }

    /** The bytes behind a content URI, at most 10 MB. */
    fun read(context: Context, uri: Uri): ByteArray = readLimited(context, uri, Blob.MAX_IMAGE_BYTES, "image")

    fun readLimited(context: Context, uri: Uri, limit: Long, what: String): ByteArray {
        checkSource(context, uri)
        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size() + n > limit) throw ImageException("This $what is larger than ${limit / 1024 / 1024} MB")
                    out.write(buf, 0, n)
                }
                return out.toByteArray()
            }
        } catch (e: ImageException) {
            throw e
        } catch (e: Exception) {
            throw ImageException("Could not read the image: ${e.message ?: "unknown error"}")
        }
        throw ImageException("Could not open the image")
    }

    /** The name the sharing app gave the file (untrusted text: the receiver sanitises it). */
    fun displayName(context: Context, uri: Uri): String {
        try {
            context.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0)?.let { return it.take(255) }
            }
        } catch (e: Exception) {
            // a misbehaving provider: fall through to the default name
        }
        return uri.lastPathSegment?.take(255) ?: "file"
    }

    class Header(val mime: String, val w: Int, val h: Int)

    /** The real format and size from the header only, before any pixel is decoded. */
    fun header(bytes: ByteArray): Header {
        val o = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, o)
        val mime = o.outMimeType
        if (mime == null || mime !in MIMES || o.outWidth <= 0 || o.outHeight <= 0) throw ImageException("Unsupported image (use PNG, JPEG, WebP or GIF)")
        if (o.outWidth > MAX_SIDE || o.outHeight > MAX_SIDE || o.outWidth.toLong() * o.outHeight > MAX_PIXELS) throw ImageException("The image is too large to send")
        return Header(mime, o.outWidth, o.outHeight)
    }

    class Pasteable(val bytes: ByteArray, val ext: String)

    /**
     * What goes on the clipboard for other apps. WebP is what travels (small), but apps like Telegram turn a pasted
     * WebP into a sticker, so a WebP becomes a PNG here (lossless, so a screenshot stays pixel-exact). Moderate sizes only;
     * anything bigger, or any failure, keeps the original bytes.
     */
    fun forClipboard(bytes: ByteArray, meta: Blob.ImageMeta): Pasteable {
        val plain = Pasteable(bytes, when (meta.mime) { "image/jpeg" -> "jpg"; "image/png" -> "png"; "image/gif" -> "gif"; else -> "webp" })
        if (meta.mime != "image/webp" || meta.w.toLong() * meta.h > REENCODE_MAX_PIXELS) return plain
        return try {
            val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 }) ?: return plain
            val out = ByteArrayOutputStream()
            val ok = bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
            bmp.recycle()
            if (ok) Pasteable(out.toByteArray(), "png") else plain
        } catch (e: OutOfMemoryError) {
            plain
        }
    }

    /** What an incoming image clip announced must match what the bytes really are. */
    fun check(bytes: ByteArray, meta: Blob.ImageMeta) {
        val h = header(bytes)
        if (h.mime != meta.mime || h.w != meta.w || h.h != meta.h) throw ImageException("The image does not match its description")
    }

    /** JPEG and WebP are kept as they are; a PNG becomes lossless WebP when that is smaller (API 30+). */
    fun prepare(original: ByteArray): Prepared {
        val head = header(original)
        var bytes = original
        var mime = head.mime
        // Re-encoding needs the whole bitmap in memory (4 bytes a pixel): only for moderate sizes, else send the PNG as it is
        if (mime == "image/png" && Build.VERSION.SDK_INT >= 30 && head.w.toLong() * head.h <= REENCODE_MAX_PIXELS) {
            try {
                val bmp = BitmapFactory.decodeByteArray(original, 0, original.size, BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 })
                if (bmp != null) {
                    val out = ByteArrayOutputStream()
                    @Suppress("DEPRECATION")
                    if (bmp.compress(Bitmap.CompressFormat.WEBP_LOSSLESS, 100, out) && out.size() < original.size * 0.9) {
                        bytes = out.toByteArray()
                        mime = "image/webp"
                    }
                    bmp.recycle()
                }
            } catch (e: OutOfMemoryError) {
                // keep the original PNG
            }
        }
        return Prepared(bytes, mime, head.w, head.h, thumbnail(original, head))
    }

    private fun thumbnail(bytes: ByteArray, head: Header): String? {
        var sample = 1
        while (maxOf(head.w, head.h) / (sample * 2) >= THUMB_SIDE) sample *= 2
        val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, BitmapFactory.Options().apply { inSampleSize = sample }) ?: return null
        val scale = THUMB_SIDE.toFloat() / maxOf(bmp.width, bmp.height)
        val scaled = if (scale < 1f) Bitmap.createScaledBitmap(bmp, maxOf(1, (bmp.width * scale).toInt()), maxOf(1, (bmp.height * scale).toInt()), true) else bmp
        val out = ByteArrayOutputStream()
        scaled.compress(Bitmap.CompressFormat.JPEG, 70, out)
        if (scaled !== bmp) scaled.recycle()
        bmp.recycle()
        return Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    }
}
