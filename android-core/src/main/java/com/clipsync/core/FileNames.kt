package com.clipsync.core

/**
 * A file name that arrived from another device is untrusted text. [safe] makes it safe to save under; the rules are
 * defined by tests/vectors/filename.json (scripts/gen-filename-vectors.mjs) and identical in the web page and the desktop agent.
 */
object FileNames {
    private val RUNNABLE = setOf(
        "exe", "bat", "cmd", "com", "scr", "msi", "msp", "mst", "ps1", "ps1xml", "psm1", "psd1", "vbs", "vbe", "js", "jse", "jar", "app", "command",
        "sh", "bash", "zsh", "csh", "desktop", "lnk", "url", "scf", "pif", "msc", "wsh", "ws", "wsf", "wsc", "hta", "cpl", "dll", "sys", "inf", "reg",
        "chm", "dmg", "pkg", "mpkg", "apk", "ipa", "deb", "rpm", "iso", "img", "vhd", "vhdx", "xll", "xlam", "docm", "xlsm", "pptm", "terminal",
        "workflow", "webloc", "fileloc", "mobileconfig", "appimage", "run", "action", "gadget", "scpt", "scptd", "applescript", "py", "pyw",
    )
    private val DEVICE = Regex("^(con|prn|aux|nul|(com|lpt)[1-9\u00b9\u00b2\u00b3])$", RegexOption.IGNORE_CASE)
    private val FORMAT = listOf(
        0xad..0xad, 0x600..0x605, 0x61c..0x61c, 0x6dd..0x6dd, 0x70f..0x70f, 0x8e2..0x8e2, 0x180e..0x180e, 0x200b..0x200f, 0x2028..0x202e,
        0x2060..0x2064, 0x2066..0x206f, 0xfeff..0xfeff, 0xfff9..0xfffb, 0x110bd..0x110bd, 0x1bca0..0x1bca3, 0x1d173..0x1d17a, 0xe0001..0xe0001, 0xe0020..0xe007f,
    )
    private val TRIM = listOf(0x20..0x20, 0x2e..0x2e, 0xa0..0xa0, 0x1680..0x1680, 0x2000..0x200a, 0x202f..0x202f, 0x205f..0x205f, 0x3000..0x3000)
    private const val MAX = 120
    private const val MAX_EXT = 16

    private fun inRanges(cp: Int, ranges: List<IntRange>) = ranges.any { cp in it }
    private fun bytes(s: String) = s.toByteArray(Charsets.UTF_8).size
    private fun codePoints(s: String) = s.codePoints().toArray().toMutableList()
    private fun string(cps: List<Int>) = String(cps.toIntArray(), 0, cps.size)

    fun safe(input: String): String {
        var s = string(codePoints(input).map { cp ->
            if (cp < 0x80 && "\\/:*?\"<>|".indexOf(cp.toChar()) >= 0 || cp < 0x20 || cp in 0x7f..0x9f || inRanges(cp, FORMAT)) '_'.code else cp
        })
        if (bytes(s) > MAX) {
            val dot = s.lastIndexOf('.')
            val ext = if (dot > 0 && bytes(s.substring(dot)) <= MAX_EXT) s.substring(dot) else ""
            val base = codePoints(if (ext.isNotEmpty()) s.substring(0, dot) else s)
            while (base.isNotEmpty() && bytes(string(base) + ext) > MAX) base.removeAt(base.size - 1)
            s = string(base) + ext
        }
        val cps = codePoints(s)
        while (cps.isNotEmpty() && inRanges(cps.first(), TRIM)) cps.removeAt(0)
        while (cps.isNotEmpty() && inRanges(cps.last(), TRIM)) cps.removeAt(cps.size - 1)
        s = string(cps)
        val base0 = codePoints(s.substringBefore('.'))
        while (base0.isNotEmpty() && inRanges(base0.last(), TRIM)) base0.removeAt(base0.size - 1)
        if (DEVICE.matches(string(base0))) s = "_$s"
        if (s.isEmpty()) s = "file"
        val dot = s.lastIndexOf('.')
        if (dot > 0 && s.substring(dot + 1).lowercase() in RUNNABLE) s += ".download"
        return s
    }
}
