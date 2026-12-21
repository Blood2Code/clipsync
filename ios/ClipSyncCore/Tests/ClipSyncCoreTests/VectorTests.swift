import XCTest
@testable import ClipSyncCore

/// The vectors are copied from tests/vectors (the same files the web page, the Mac agent and Android check).
/// Refresh them with: cp ../../tests/vectors/*.json Tests/ClipSyncCoreTests/vectors/
final class VectorTests: XCTestCase {
    func load(_ name: String) throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "vectors"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    func testCrypto() throws {
        let c = try load("crypto"); let key = Data(hex: c["keyHex"] as! String)!
        for v in c["vectors"] as! [[String: Any]] {
            let pt = v["plaintext"] as! String
            XCTAssertEqual(try Crypto.encryptBytes(key, Data(pt.utf8), nonce: Data(hex: v["nonceHex"] as! String)!), v["payload"] as? String)
            XCTAssertEqual(try Crypto.decrypt(key, v["payload"] as! String), pt)
        }
        for v in c["invalid"] as! [[String: Any]] { XCTAssertThrowsError(try Crypto.decrypt(key, v["payload"] as! String)) }
    }

    /// Argon2id is the one step the Mac-side check could not run: this proves the password -> keys chain end to end.
    func testAccount() throws {
        let a = try load("account")
        let kdf = a["kdf"] as! [String: Any]
        let params = Account.Kdf(memoryKiB: kdf["memoryKiB"] as! Int, iterations: kdf["iterations"] as! Int, parallelism: kdf["parallelism"] as! Int)
        for v in a["vectors"] as! [[String: Any]] {
            let d = try Account.derive(password: v["password"] as! String, saltBase64URL: a["saltBase64Url"] as! String, kdf: params)
            XCTAssertEqual(d.masterKey.hex, v["masterKeyHex"] as? String, v["name"] as! String)
            XCTAssertEqual(d.authKey, v["authKey"] as? String)
            XCTAssertEqual(d.kek.hex, v["kekHex"] as? String)
            XCTAssertNoThrow(try Account.unwrapKey(d.kek, v["wrappedAccountKey"] as! String))
        }
    }

    func testBlob() throws {
        let b = try load("blob"); let key = Data(hex: b["groupKeyHex"] as! String)!, salt = Data(hex: b["saltHex"] as! String)!
        let id = b["blobId"] as! String
        for v in b["vectors"] as! [[String: Any]] {
            let plain = Data((0..<(v["plaintextLength"] as! Int)).map { UInt8(($0 * 7 + 3) % 256) })
            let sealed = try Blob.seal(groupKey: key, blobId: id, plain: plain, salt: salt)
            XCTAssertEqual(sealed.count, v["blobLength"] as? Int)
            XCTAssertEqual(try Blob.open(groupKey: key, blobId: id, blob: sealed), plain)
            XCTAssertThrowsError(try Blob.open(groupKey: key, blobId: "123e4567-e89b-12d3-a456-426614174001", blob: sealed))
        }
    }

    func testFileNames() throws {
        for v in try load("filename")["vectors"] as! [[String: Any]] {
            XCTAssertEqual(FileNames.safe(v["input"] as! String), v["expected"] as? String)
        }
    }
}
