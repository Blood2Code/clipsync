package com.clipsync.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.File

/** The safe-name rules must reproduce the shared vectors (same as web and the desktop agent). */
class FileNamesTest {
    @Test
    fun reproducesEverySharedVector() {
        val arr = JSONObject(File("../tests/vectors/filename.json").readText()).getJSONArray("vectors")
        for (i in 0 until arr.length()) {
            val c = arr.getJSONObject(i)
            assertEquals(c.getString("input"), c.getString("expected"), FileNames.safe(c.getString("input")))
        }
    }

    @Test
    fun fileMetaRoundTripAndValidation() {
        val m = Blob.FileMeta("123e4567-e89b-12d3-a456-426614174000", "a.pdf", "application/pdf", 1234)
        val back = Blob.parseFileMeta(Blob.encodeFileMeta(m))!!
        assertEquals("a.pdf", back.name)
        assertNull(Blob.parseFileMeta("hello"))
        assertNull(Blob.parseFileMeta(Blob.encodeFileMeta(Blob.FileMeta(m.blob, "a", "x", 51L * 1024 * 1024))))
        // between the server limit and the network limit it is a valid announcement (only a device on the same network can serve it)
        org.junit.Assert.assertNotNull(Blob.parseFileMeta(Blob.encodeFileMeta(Blob.FileMeta(m.blob, "a", "x", 40L * 1024 * 1024))))
        assertNull(Blob.parseFileMeta(Blob.encodeFileMeta(Blob.FileMeta("../x", "a", "x", 1))))
    }
}
