import Foundation
import CryptoKit

/// Account keys (v2). The password never leaves the phone:
///   password --NFKC--> Argon2id --> master key --HKDF--> auth key (proves identity to the server)
///                                          \--HKDF--> kek      (unwraps the account key; stays here)
/// tests/vectors/account.json pins each step, shared with the web page, the Mac agent and Android.
public enum Account {
    public struct Kdf: Equatable {
        public let memoryKiB: Int, iterations: Int, parallelism: Int
        public init(memoryKiB: Int, iterations: Int, parallelism: Int) { self.memoryKiB = memoryKiB; self.iterations = iterations; self.parallelism = parallelism }

        /// A server that asks for weaker parameters than ours would make the password cheaper to guess.
        public func check() throws {
            guard memoryKiB >= Account.defaultKdf.memoryKiB && iterations >= Account.defaultKdf.iterations else {
                throw Crypto.CryptoError("The server asked for weaker password hashing than this app allows")
            }
            guard memoryKiB <= 1_048_576 && iterations <= 20 && (1...8).contains(parallelism) else {
                throw Crypto.CryptoError("The server asked for unreasonable password hashing settings")
            }
        }
    }
    public static let defaultKdf = Kdf(memoryKiB: 65536, iterations: 3, parallelism: 1)

    public struct Derived { public let masterKey: Data, authKey: String, kek: Data }

    /// Slow on purpose (64 MiB): never call it on the main thread.
    public static func derive(password: String, saltBase64URL: String, kdf: Kdf = defaultKdf) throws -> Derived {
        try kdf.check()
        guard let salt = Base64.decodeURL(saltBase64URL) else { throw Crypto.CryptoError("bad salt") }
        let master = try Argon.hash(password: Data(password.precomposedStringWithCompatibilityMapping.utf8), salt: salt, kdf: kdf)
        return derived(fromMaster: master)
    }

    public static func derived(fromMaster master: Data) -> Derived {
        Derived(masterKey: master, authKey: Base64.encodeURL(hkdf(master, info: "clipsync/v2/auth")), kek: hkdf(master, info: "clipsync/v2/kek"))
    }

    /// HKDF-SHA256 (RFC 5869). An empty salt is a block of 32 zeros; one output block (32 bytes).
    public static func hkdf(_ ikm: Data, salt: Data = Data(), info: String) -> Data {
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt.isEmpty ? Data(count: 32) : salt,
                                       info: Data(info.utf8), outputByteCount: 32)
        return k.withUnsafeBytes { Data($0) }
    }

    public static func wrapKey(_ wrapper: Data, _ key: Data) throws -> String { try Crypto.encryptBytes(wrapper, key) }

    public static func unwrapKey(_ wrapper: Data, _ wrapped: String) throws -> Data {
        let key = try Crypto.decryptBytes(wrapper, wrapped)
        guard key.count == Crypto.keyLen else { throw Crypto.CryptoError("a wrapped key must hold \(Crypto.keyLen) bytes") }
        return key
    }
}
