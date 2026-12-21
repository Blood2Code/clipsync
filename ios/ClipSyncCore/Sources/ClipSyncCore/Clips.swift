import Foundation

public enum ClipKind {
    case text(String)
    case image(Blob.ImageMeta)
    case file(Blob.FileMeta)
}

public struct Clip: Identifiable {
    public let id: String
    public let createdAt: Date
    public let kind: ClipKind
}

/// Sending and receiving, on top of Api and Blob. Everything is encrypted with the group key before it leaves.
public struct Sync {
    public let store: Store
    public init(store: Store = Store()) { self.store = store }

    private func make() throws -> (Api, Data, String) {
        guard let token = store.token, let key = store.groupKey else { throw ApiError("Sign in first", unauthorized: true) }
        return (Api(server: store.server, token: token), key, store.groupId)
    }

    public func sendText(_ text: String) async throws {
        guard !text.isEmpty else { throw ApiError("The clipboard is empty") }
        guard text.utf8.count <= 512 * 1024 else { throw ApiError("The text is too large to send") }
        let (api, key, group) = try make()
        try await api.postClip(id: UUID().uuidString.lowercased(), payload: try Crypto.encrypt(key, text), createdAt: Date(), groupId: group)
    }

    public func sendFile(data: Data, name: String, mime: String) async throws {
        guard Int64(data.count) <= Blob.maxFileBytes else { throw ApiError("Files up to 25 MB can be sent") }
        let (api, key, group) = try make()
        let blobId = UUID().uuidString.lowercased()
        try await api.putBlob(id: blobId, data: try Blob.seal(groupKey: key, blobId: blobId, plain: data))
        let meta = Blob.FileMeta(blob: blobId, name: name, mime: mime, size: Int64(data.count))
        try await api.postClip(id: UUID().uuidString.lowercased(), payload: try Crypto.encrypt(key, Blob.encodeFileMeta(meta)), createdAt: Date(), groupId: group)
    }

    public func recent(limit: Int = 30) async throws -> [Clip] {
        let (api, key, _) = try make()
        let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let f2 = ISO8601DateFormatter()
        return try await api.listClips(limit: limit).compactMap { c in
            guard let text = try? Crypto.decrypt(key, c.payload) else { return nil }
            let kind: ClipKind
            if let m = Blob.parseFileMeta(text) { kind = .file(m) } else if let m = Blob.parseImageMeta(text) { kind = .image(m) } else { kind = .text(text) }
            return Clip(id: c.id, createdAt: f.date(from: c.createdAt) ?? f2.date(from: c.createdAt) ?? Date(), kind: kind)
        }
    }

    public func download(blobId: String, maxBytes: Int64) async throws -> Data {
        let (api, key, _) = try make()
        return try Blob.open(groupKey: key, blobId: blobId, blob: try await api.getBlob(id: blobId, maxBytes: maxBytes + 1024))
    }

    /// The device may have been moved to another group from the web page: fetch the current group key.
    public func refreshGroup() async throws {
        let (api, _, _) = try make()
        guard let account = store.accountKey else { return }
        let me = try await api.me()
        store.updateGroup(key: try Account.unwrapKey(account, me.wrappedGroupKey), id: me.groupId, name: me.groupName)
    }
}
