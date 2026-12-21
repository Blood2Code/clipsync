import Foundation

/// The integration entry point: sign in or pair, send, receive, live updates. No Keychain and no UI: you decide where the
/// `ClipSyncSession` (it holds secrets) is stored. Everything is encrypted here; the server only sees ciphertext.
public struct ClipSyncSession: Codable {
    public var server: String, token: String, deviceId: String, groupId: String
    /// base64url, 32 bytes
    public var accountKey: String, groupKey: String
}

public enum ClipSyncContent {
    case text(String)
    case image(Blob.ImageMeta)
    case file(Blob.FileMeta)
}

public struct ClipSyncClip: Identifiable {
    public let id: String
    public let createdAt: Date
    public let content: ClipSyncContent
}

public enum ClipSyncEvent {
    case live
    case clip(ClipSyncClip)
    case deleted(String)
    case reconnecting
    case error(Error)
}

public final class ClipSyncClient {
    public let server: String
    public let deviceId: String
    private let lock = NSLock()
    private var token: String
    private var groupId: String
    private let accountKey: Data
    private var groupKey: Data

    public init(session s: ClipSyncSession) throws {
        server = try Api.normalize(s.server)
        deviceId = s.deviceId; token = s.token; groupId = s.groupId
        guard let a = Base64.decodeURL(s.accountKey), let g = Base64.decodeURL(s.groupKey), a.count == 32, g.count == 32 else {
            throw ApiError("The session keys are invalid")
        }
        accountKey = a; groupKey = g
    }

    /// Everything needed to come back later. Contains secrets: keep it in a Keychain, never in logs or UserDefaults.
    public var session: ClipSyncSession {
        lock.lock(); defer { lock.unlock() }
        return ClipSyncSession(server: server, token: token, deviceId: deviceId, groupId: groupId,
                               accountKey: Base64.encodeURL(accountKey), groupKey: Base64.encodeURL(groupKey))
    }

    private func setGroup(_ key: Data, _ id: String) { lock.lock(); groupKey = key; groupId = id; lock.unlock() }
    private var api: Api { lock.lock(); defer { lock.unlock() }; return Api(server: server, token: token) }
    private var keys: (group: Data, id: String) { lock.lock(); defer { lock.unlock() }; return (groupKey, groupId) }

    // MARK: joining

    /// Password sign-in (about a second of hashing).
    public static func signIn(server: String, username: String, password: String, deviceName: String) async throws -> ClipSyncClient {
        let s = try await Session.signIn(server: server, username: username, password: password, deviceName: deviceName)
        return try await finish(s)
    }

    /// Creates an account and signs in as its first device. Use a long password (12+): it is the encryption key.
    public static func register(server: String, username: String, password: String, deviceName: String, groupName: String = "Default") async throws -> ClipSyncClient {
        let server = try Api.normalize(server)
        let salt = Base64.encodeURL(Crypto.generateKey().prefix(16))
        let derived = try await Task.detached { try Account.derive(password: password, saltBase64URL: salt) }.value
        let accountKey = Crypto.generateKey(), groupKey = Crypto.generateKey()
        let r = try await Api(server: server).register(
            username: username, salt: salt, authKey: derived.authKey, wrappedAccountKey: try Account.wrapKey(derived.kek, accountKey),
            groupName: groupName, wrappedGroupKey: try Account.wrapKey(accountKey, groupKey), deviceName: deviceName)
        let me = try await Api(server: server, token: r.token).me()
        return try ClipSyncClient(session: ClipSyncSession(server: server, token: r.token, deviceId: me.deviceId, groupId: r.groupId,
                                                           accountKey: Base64.encodeURL(accountKey), groupKey: Base64.encodeURL(groupKey)))
    }

    /// Joins with a pairing link. Show the user `link.host` and get their confirmation before calling `pair`:
    /// the link carries the account key, so a link from a stranger's server must not be trusted.
    public static func parsePairing(_ uri: String) throws -> Session.PairingLink { try Session.parsePairing(uri) }

    public static func pair(_ link: Session.PairingLink, deviceName: String) async throws -> ClipSyncClient {
        try await finish(try await Session.pair(link, deviceName: deviceName))
    }

    private static func finish(_ s: SignedIn) async throws -> ClipSyncClient {
        let me = try await Api(server: s.server, token: s.token).me()
        return try ClipSyncClient(session: ClipSyncSession(server: s.server, token: s.token, deviceId: me.deviceId, groupId: s.groupId,
                                                           accountKey: Base64.encodeURL(s.accountKey), groupKey: Base64.encodeURL(s.groupKey)))
    }

    // MARK: sending and reading

    @discardableResult
    public func sendText(_ text: String) async throws -> String {
        guard !text.isEmpty else { throw ApiError("There is nothing to send") }
        guard text.utf8.count <= 512 * 1024 else { throw ApiError("The text is too large (limit 512 KiB)") }
        return try await post(text)
    }

    @discardableResult
    public func sendFile(_ data: Data, name: String, mime: String = "application/octet-stream") async throws -> String {
        guard Int64(data.count) <= Blob.maxFileBytes else { throw ApiError("Files up to 25 MB can be sent") }
        let blobId = UUID().uuidString.lowercased()
        try await api.putBlob(id: blobId, data: try Blob.seal(groupKey: keys.group, blobId: blobId, plain: data))
        return try await post(Blob.encodeFileMeta(Blob.FileMeta(blob: blobId, name: name, mime: mime, size: Int64(data.count))))
    }

    private func post(_ text: String) async throws -> String {
        let (key, group) = keys
        let id = UUID().uuidString.lowercased()
        try await api.postClip(id: id, payload: try Crypto.encrypt(key, text), createdAt: Date(), groupId: group)
        return id
    }

    /// Newest first. Clips that cannot be decrypted are left out.
    public func recent(limit: Int = 50) async throws -> [ClipSyncClip] {
        try await api.listClips(limit: min(max(limit, 1), 200)).compactMap { open(id: $0.id, payload: $0.payload, createdAt: $0.createdAt) }
    }

    public func download(_ clip: ClipSyncClip) async throws -> Data {
        let blob: String, max: Int64
        switch clip.content {
        case .file(let m): blob = m.blob; max = Blob.maxFileBytes
        case .image(let m): blob = m.blob; max = Blob.maxImageBytes
        case .text: throw ApiError("Text clips have no file to download")
        }
        return try Blob.open(groupKey: keys.group, blobId: blob, blob: try await api.getBlob(id: blob, maxBytes: max + 1024))
    }

    /// The file name of a file clip made safe to save under. Never use the sender's name as it is.
    public static func safeFileName(_ clip: ClipSyncClip) -> String {
        if case .file(let m) = clip.content { return FileNames.safe(m.name) }
        return ""
    }

    private func open(id: String, payload: String, createdAt: String) -> ClipSyncClip? {
        guard let text = try? Crypto.decrypt(keys.group, payload) else { return nil }
        let content: ClipSyncContent
        if let m = Blob.parseFileMeta(text) { content = .file(m) } else if let m = Blob.parseImageMeta(text) { content = .image(m) } else { content = .text(text) }
        let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return ClipSyncClip(id: id, createdAt: f.date(from: createdAt) ?? ISO8601DateFormatter().date(from: createdAt) ?? Date(), content: content)
    }

    // MARK: live

    /// Clips from the other devices of the group, as they arrive. Reconnects by itself; cancel the consuming task to stop.
    public func events() -> AsyncStream<ClipSyncEvent> {
        AsyncStream { continuation in
            let task = Task {
                var retry = 0
                while !Task.isCancelled {
                    await self.runSocket(continuation, onReady: { retry = 0 })
                    if Task.isCancelled { break }
                    continuation.yield(.reconnecting)
                    try? await Task.sleep(nanoseconds: UInt64(min(30.0, pow(2.0, Double(min(retry, 5)))) * 1_000_000_000))
                    retry += 1
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    private func runSocket(_ out: AsyncStream<ClipSyncEvent>.Continuation, onReady: () -> Void) async {
        guard var comps = URLComponents(string: server + "/ws") else { return }
        comps.scheme = comps.scheme == "https" ? "wss" : "ws"
        let ws = URLSession.shared.webSocketTask(with: comps.url!)
        ws.resume()
        defer { ws.cancel(with: .normalClosure, reason: nil) }
        let tokenNow = api.token ?? ""
        do {
            try await ws.send(.string(String(data: try JSONSerialization.data(withJSONObject: ["type": "auth", "token": tokenNow]), encoding: .utf8)!))
            let ping = Task { while !Task.isCancelled { try? await Task.sleep(nanoseconds: 25_000_000_000); try? await ws.send(.string("{\"type\":\"ping\"}")) } }
            defer { ping.cancel() }
            while !Task.isCancelled {
                guard case .string(let text) = try await ws.receive(), let msg = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] else { continue }
                switch msg["type"] as? String {
                case "ready": onReady(); out.yield(.live)
                case "clip":
                    if let c = msg["clip"] as? [String: Any], let id = c["id"] as? String, let p = c["payload"] as? String, let at = c["createdAt"] as? String {
                        if let clip = open(id: id, payload: p, createdAt: at) { out.yield(.clip(clip)) }
                        else { out.yield(.error(ApiError("A clip could not be decrypted"))) }
                    }
                case "deleted": if let id = msg["id"] as? String { out.yield(.deleted(id)) }
                case "group_changed": do { try await refreshGroup() } catch { out.yield(.error(error)) }
                default: break
                }
            }
        } catch { /* closed or network error: the caller reconnects */ }
    }

    // MARK: account

    /// A single-use link (valid 5 minutes) that signs another device into this account. It carries the account key: treat it as a secret.
    public func createPairingURI() async throws -> String {
        let code = try await api.pairStart()
        var c = URLComponents(string: "clipsync://pair")!
        c.queryItems = [URLQueryItem(name: "s", value: server), URLQueryItem(name: "c", value: code)]
        return c.string!.replacingOccurrences(of: "+", with: "%2B") + "&k=" + Base64.encodeURL(accountKey)
    }

    /// The device may have been moved to another group from the web page: fetch the current group key.
    public func refreshGroup() async throws {
        let me = try await api.me()
        let key = try Account.unwrapKey(accountKey, me.wrappedGroupKey)
        setGroup(key, me.groupId)
    }

    /// Removes this device from the account. The session is no longer valid.
    public func signOut() async throws { try await api.deleteDevice(id: deviceId) }
}
