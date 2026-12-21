import Foundation
import Argon2Swift

/// The only file that needs the Argon2Swift package (Argon2id, version 1.3, 32 output bytes).
enum Argon {
    static func hash(password: Data, salt: Data, kdf: Account.Kdf) throws -> Data {
        let r = try Argon2Swift.hashPasswordBytes(password: password, salt: Salt(bytes: salt), iterations: kdf.iterations,
                                                  memory: kdf.memoryKiB, parallelism: kdf.parallelism, length: 32, type: .id, version: .V13)
        return r.hashData()
    }
}
