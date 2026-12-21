import Foundation
import CryptoKit

/// Encrypted blob "CSB1", byte for byte as in scripts/gen-blob-vectors.mjs:
///   blob  = "CSB1" || salt(16) || chunk_0 || ... || chunk_n
///   key   = HKDF-SHA256(group key, salt, "clipsync/v2/blob")
///   chunk = AES-256-GCM(key, nonce = 11-byte big-endian counter || final flag, aad = blob id as lowercase text, up to 64 KiB)
public enum Blob {
    static let magic = Data([0x43, 0x53, 0x42, 0x31])
    static let saltLen = 16, header = 20, chunk = 65536, tag = 16
    public static let maxImageBytes: Int64 = 10 * 1024 * 1024
    public static let maxFileBytes: Int64 = 25 * 1024 * 1024

    public struct BlobError: Error, LocalizedError {
        public let message: String
        public var errorDescription: String? { message }
    }

    static func nonce(_ index: UInt64, last: Bool) throws -> AES.GCM.Nonce {
        var n = Data(count: 12)
        for i in 0..<8 { n[3 + i] = UInt8((index >> UInt64(8 * (7 - i))) & 0xff) }
        n[11] = last ? 1 : 0
        return try AES.GCM.Nonce(data: n)
    }

    static func key(_ groupKey: Data, _ salt: Data) -> SymmetricKey {
        SymmetricKey(data: Account.hkdf(groupKey, salt: salt, info: "clipsync/v2/blob"))
    }

    public static func seal(groupKey: Data, blobId: String, plain: Data, salt: Data? = nil) throws -> Data {
        let salt = salt ?? Data((0..<saltLen).map { _ in UInt8.random(in: 0...255) })
        let k = key(groupKey, salt)
        let count = max(1, (plain.count + chunk - 1) / chunk)
        var out = magic + salt
        let aad = Data(blobId.lowercased().utf8)
        for i in 0..<count {
            let from = min(i * chunk, plain.count), to = min((i + 1) * chunk, plain.count)
            let box = try AES.GCM.seal(plain.subdata(in: from..<to), using: k, nonce: try nonce(UInt64(i), last: i == count - 1), authenticating: aad)
            out += box.ciphertext + box.tag
        }
        return out
    }

    public static func open(groupKey: Data, blobId: String, blob: Data) throws -> Data {
        guard blob.count >= header + tag, blob.prefix(4) == magic else { throw BlobError(message: "not an encrypted blob") }
        let k = key(groupKey, blob.subdata(in: 4..<header))
        let body = blob.count - header, full = chunk + tag
        let count = max(1, (body + full - 1) / full)
        let aad = Data(blobId.lowercased().utf8)
        var out = Data()
        do {
            for i in 0..<count {
                let from = header + i * full, to = min(from + full, blob.count)
                let part = blob.subdata(in: from..<to)
                guard part.count >= tag else { throw BlobError(message: "damaged") }
                let box = try AES.GCM.SealedBox(nonce: try nonce(UInt64(i), last: i == count - 1), ciphertext: part.dropLast(tag), tag: part.suffix(tag))
                out += try AES.GCM.open(box, using: k, authenticating: aad)
            }
        } catch {
            throw BlobError(message: "file is damaged or the key is wrong")
        }
        return out
    }

    // ---- announcements: ordinary encrypted text clips, prefix + JSON ----
    public static let imagePrefix = "clipsync:image:v1:"
    public static let filePrefix = "clipsync:file:v1:"

    public struct ImageMeta { public let blob: String, mime: String, w: Int, h: Int, size: Int64, thumb: String?, thumbMime: String? }
    public struct FileMeta { public let blob: String, name: String, mime: String, size: Int64
        public init(blob: String, name: String, mime: String, size: Int64) { self.blob = blob; self.name = name; self.mime = mime; self.size = size } }

    static func isUUID(_ s: String) -> Bool { s.count == 36 && s.allSatisfy { $0.isHexDigit || $0 == "-" } }

    public static func encodeFileMeta(_ m: FileMeta) -> String {
        let d = try! JSONSerialization.data(withJSONObject: ["blob": m.blob, "name": m.name, "mime": m.mime, "size": m.size], options: [.sortedKeys])
        return filePrefix + String(decoding: d, as: UTF8.self)
    }

    public static func parseFileMeta(_ text: String) -> FileMeta? {
        guard text.hasPrefix(filePrefix),
              let j = try? JSONSerialization.jsonObject(with: Data(text.dropFirst(filePrefix.count).utf8)) as? [String: Any],
              let blob = j["blob"] as? String, let name = j["name"] as? String, let mime = j["mime"] as? String,
              let size = (j["size"] as? NSNumber)?.int64Value,
              isUUID(blob), name.count <= 1000, mime.count <= 200, (0...maxFileBytes).contains(size) else { return nil }
        return FileMeta(blob: blob, name: name, mime: mime, size: size)
    }

    public static func parseImageMeta(_ text: String) -> ImageMeta? {
        guard text.hasPrefix(imagePrefix),
              let j = try? JSONSerialization.jsonObject(with: Data(text.dropFirst(imagePrefix.count).utf8)) as? [String: Any],
              let blob = j["blob"] as? String, let mime = j["mime"] as? String,
              let w = (j["w"] as? NSNumber)?.intValue, let h = (j["h"] as? NSNumber)?.intValue,
              let size = (j["size"] as? NSNumber)?.int64Value,
              isUUID(blob), ["image/webp", "image/jpeg", "image/png", "image/gif"].contains(mime), (0...maxImageBytes).contains(size) else { return nil }
        let thumb = (j["thumb"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        return ImageMeta(blob: blob, mime: mime, w: w, h: h, size: size, thumb: thumb, thumbMime: j["thumbMime"] as? String)
    }
}
