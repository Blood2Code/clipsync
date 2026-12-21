import Foundation

/// A file name from another device is untrusted text. `safe` makes it safe to save under; the rules are pinned by
/// tests/vectors/filename.json and are identical in the web page, the desktop agent and Android.
public enum FileNames {
    static let runnable: Set<String> = [
        "exe", "bat", "cmd", "com", "scr", "msi", "msp", "mst", "ps1", "ps1xml", "psm1", "psd1", "vbs", "vbe", "js", "jse", "jar", "app", "command",
        "sh", "bash", "zsh", "csh", "desktop", "lnk", "url", "scf", "pif", "msc", "wsh", "ws", "wsf", "wsc", "hta", "cpl", "dll", "sys", "inf", "reg",
        "chm", "dmg", "pkg", "mpkg", "apk", "ipa", "deb", "rpm", "iso", "img", "vhd", "vhdx", "xll", "xlam", "docm", "xlsm", "pptm", "terminal",
        "workflow", "webloc", "fileloc", "mobileconfig", "appimage", "run", "action", "gadget", "scpt", "scptd", "applescript", "py", "pyw",
    ]
    static let format: [ClosedRange<UInt32>] = [
        0xad...0xad, 0x600...0x605, 0x61c...0x61c, 0x6dd...0x6dd, 0x70f...0x70f, 0x8e2...0x8e2, 0x180e...0x180e, 0x200b...0x200f, 0x2028...0x202e,
        0x2060...0x2064, 0x2066...0x206f, 0xfeff...0xfeff, 0xfff9...0xfffb, 0x110bd...0x110bd, 0x1bca0...0x1bca3, 0x1d173...0x1d17a, 0xe0001...0xe0001, 0xe0020...0xe007f,
    ]
    static let trim: [ClosedRange<UInt32>] = [
        0x20...0x20, 0x2e...0x2e, 0xa0...0xa0, 0x1680...0x1680, 0x2000...0x200a, 0x202f...0x202f, 0x205f...0x205f, 0x3000...0x3000,
    ]
    static let maxBytes = 120, maxExt = 16
    static let forbidden = Set("\\/:*?\"<>|".unicodeScalars.map { $0.value })

    static func inRanges(_ cp: UInt32, _ r: [ClosedRange<UInt32>]) -> Bool { r.contains { $0.contains(cp) } }
    static func bytes(_ s: [Unicode.Scalar]) -> Int { s.reduce(0) { $0 + String($1).utf8.count } }
    static func str(_ s: [Unicode.Scalar]) -> String { var v = String.UnicodeScalarView(); v.append(contentsOf: s); return String(v) }
    static func isDevice(_ s: String) -> Bool {
        let l = s.lowercased()
        if ["con", "prn", "aux", "nul"].contains(l) { return true }
        let u = Array(l.unicodeScalars)
        guard u.count == 4, ["com", "lpt"].contains(String(l.prefix(3))) else { return false }
        return ("1"..."9").contains(String(u[3])) || [0xb9, 0xb2, 0xb3].contains(u[3].value)
    }

    public static func safe(_ input: String) -> String {
        var s: [Unicode.Scalar] = input.unicodeScalars.map { u in
            let cp = u.value
            return (cp < 0x80 && forbidden.contains(cp)) || cp < 0x20 || (0x7f...0x9f).contains(cp) || inRanges(cp, format) ? "_" : u
        }
        if bytes(s) > maxBytes {
            var ext: [Unicode.Scalar] = []; var baseEnd = s.count
            if let dot = s.lastIndex(of: "."), dot > 0, bytes(Array(s[dot...])) <= maxExt { ext = Array(s[dot...]); baseEnd = dot }
            var base = Array(s[0..<baseEnd])
            while !base.isEmpty && bytes(base + ext) > maxBytes { base.removeLast() }
            s = base + ext
        }
        while let f = s.first, inRanges(f.value, trim) { s.removeFirst() }
        while let l = s.last, inRanges(l.value, trim) { s.removeLast() }
        var base0 = Array(s.prefix { $0 != "." })
        while let l = base0.last, inRanges(l.value, trim) { base0.removeLast() }
        if isDevice(str(base0)) { s.insert("_", at: 0) }
        if s.isEmpty { s = Array("file".unicodeScalars) }
        if let dot = s.lastIndex(of: "."), dot > 0, runnable.contains(str(Array(s[(dot + 1)...])).lowercased()) { s += Array(".download".unicodeScalars) }
        return str(s)
    }
}
