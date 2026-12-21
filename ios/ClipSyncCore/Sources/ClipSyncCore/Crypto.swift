import Foundation
import CryptoKit

/// AES-256-GCM, a fresh 12-byte nonce per message.
/// Wire format: standard base64( nonce(12) || ciphertext || tag(16) ), identical to the server, web, Mac and Android clients.
public enum Crypto {
    public static let keyLen = 32
    static let nonceLen = 12
    static let tagLen = 16

    public struct CryptoError: Error, LocalizedError {
        public let message: String
        public var errorDescription: String? { message }
        init(_ m: String) { message = m }
    }

    public static func generateKey() -> Data { Data((0..<keyLen).map { _ in UInt8.random(in: 0...255) }) }

    public static func key(fromBase64URL s: String) throws -> Data {
        guard let raw = Base64.decodeURL(s.trimmingCharacters(in: .whitespacesAndNewlines)) else { throw CryptoError("key is not base64url") }
        guard raw.count == keyLen else { throw CryptoError("key must be \(keyLen) bytes, got \(raw.count)") }
        return raw
    }

    public static func encrypt(_ key: Data, _ text: String) throws -> String { try encryptBytes(key, Data(text.utf8)) }

    public static func encryptBytes(_ key: Data, _ plain: Data, nonce: Data? = nil) throws -> String {
        let n = try nonce.map { try AES.GCM.Nonce(data: $0) } ?? AES.GCM.Nonce()
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key), nonce: n)
        return (Data(n) + box.ciphertext + box.tag).base64EncodedString()
    }

    public static func decrypt(_ key: Data, _ payload: String) throws -> String {
        guard let s = String(data: try decryptBytes(key, payload), encoding: .utf8) else { throw CryptoError("text is not valid UTF-8") }
        return s
    }

    public static func decryptBytes(_ key: Data, _ payload: String) throws -> Data {
        guard let raw = Data(base64Encoded: payload) else { throw CryptoError("payload is not base64") }
        guard raw.count >= nonceLen + tagLen else { throw CryptoError("payload too short") }
        do {
            let nonce = try AES.GCM.Nonce(data: raw.prefix(nonceLen))
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: raw.dropFirst(nonceLen).dropLast(tagLen), tag: raw.suffix(tagLen))
            return try AES.GCM.open(box, using: SymmetricKey(data: key))
        } catch {
            throw CryptoError("decryption failed (wrong key or tampered data)")
        }
    }
}

public enum Base64 {
    public static func decodeURL(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
    public static func encodeURL(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

public extension Data {
    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var out = Data(); var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
            out.append(b); i = j
        }
        self = out
    }
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
