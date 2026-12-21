import Foundation

/// Sign-in and key resolution. The password is turned into keys here and never sent anywhere.
public struct SignedIn {
    public let server: String, token: String, accountKey: Data, groupKey: Data, groupId: String, groupName: String, username: String
}

public enum Session {
    public static func signIn(server: String, username: String, password: String, deviceName: String) async throws -> SignedIn {
        let server = try Api.normalize(server)
        let api = Api(server: server)
        let pre = try await api.prelogin(username: username)
        let derived: Account.Derived
        do {
            // Argon2id with 64 MiB takes a second or two: keep it off the main thread
            derived = try await Task.detached { try Account.derive(password: password, saltBase64URL: pre.salt, kdf: pre.kdf) }.value
        } catch let e as Crypto.CryptoError { throw ApiError(e.message) }
        let login = try await api.login(username: username, authKey: derived.authKey, deviceName: deviceName)
        let authed = Api(server: server, token: login.token)
        let me = try await authed.me()
        let accountKey = try unwrap(derived.kek, me.wrappedAccountKey, "Could not unlock your keys with this password")
        let groupKey = try unwrap(accountKey, me.wrappedGroupKey, "Could not unlock this device's group")
        return SignedIn(server: server, token: login.token, accountKey: accountKey, groupKey: groupKey, groupId: me.groupId, groupName: me.groupName, username: me.username)
    }

    /// Pairing by QR: clipsync://pair?s=<server>&c=<code>&k=<account key base64url>
    public struct PairingLink { public let server: String; let code: String; let accountKey: Data
        public var host: String { URL(string: server)?.host ?? server } }

    /// Reads the QR without touching the network, so the app can show where it points before anything is sent.
    public static func parsePairing(_ uri: String) throws -> PairingLink {
        let t = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix("clipsync://pair?"), let comps = URLComponents(string: t) else { throw ApiError("This QR is not a ClipSync pairing code") }
        let q = Dictionary(uniqueKeysWithValues: (comps.queryItems ?? []).compactMap { i in i.value.map { (i.name, $0) } })
        guard let s = q["s"] else { throw ApiError("QR has no server address") }
        guard let code = q["c"], !code.isEmpty else { throw ApiError("QR has no pairing code") }
        guard let k = q["k"], let accountKey = try? Crypto.key(fromBase64URL: k) else { throw ApiError("QR has an invalid key") }
        return PairingLink(server: try Api.normalize(s), code: code, accountKey: accountKey)
    }

    /// Call only after the user confirmed the server host: the QR carries the account key, so a QR from a stranger's server must not be trusted blindly.
    public static func pair(_ link: PairingLink, deviceName: String) async throws -> SignedIn {
        let server = link.server, accountKey = link.accountKey
        let claim = try await Api(server: server).claim(code: link.code, deviceName: deviceName)
        let me = try await Api(server: server, token: claim.token).me()
        let groupKey = try unwrap(accountKey, me.wrappedGroupKey, "This QR does not match your account")
        return SignedIn(server: server, token: claim.token, accountKey: accountKey, groupKey: groupKey, groupId: me.groupId, groupName: me.groupName, username: me.username)
    }

    static func unwrap(_ wrapper: Data, _ wrapped: String, _ failure: String) throws -> Data {
        do { return try Account.unwrapKey(wrapper, wrapped) } catch { throw ApiError(failure) }
    }
}
