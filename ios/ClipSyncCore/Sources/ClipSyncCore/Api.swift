import Foundation

public struct ApiError: Error, LocalizedError {
    public let message: String
    public let unauthorized: Bool
    public init(_ m: String, unauthorized: Bool = false) { message = m; self.unauthorized = unauthorized }
    public var errorDescription: String? { message }
}

/// The server's REST API (see android-core Api.kt). Only ciphertext ever goes through here.
public struct Api {
    public let server: String
    public var token: String?
    public init(server: String, token: String? = nil) { self.server = server; self.token = token }

    /// https anywhere; http only for local testing hosts. Returns the URL without a trailing slash.
    public static func normalize(_ input: String) throws -> String {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasSuffix("/") { s.removeLast() }
        guard let u = URL(string: s), let scheme = u.scheme, let host = u.host, !host.isEmpty else { throw ApiError("Server address must start with https://") }
        switch scheme {
        case "https": break
        case "http": guard ["localhost", "127.0.0.1"].contains(host) else { throw ApiError("Plain http is only allowed for local testing; use https://") }
        default: throw ApiError("Server address must start with https://")
        }
        return s
    }

    private func request(_ path: String, method: String = "GET", json: [String: Any]? = nil, body: Data? = nil, timeout: TimeInterval = 20) -> URLRequest {
        var r = URLRequest(url: URL(string: server + path)!, timeoutInterval: timeout)
        r.httpMethod = method
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        if let t = token { r.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization") }
        if let json { r.httpBody = try? JSONSerialization.data(withJSONObject: json); r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        if let body { r.httpBody = body; r.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type") }
        return r
    }

    private func run(_ r: URLRequest) async throws -> (Int, Data) {
        do {
            let (data, resp) = try await URLSession.shared.data(for: r)
            return ((resp as? HTTPURLResponse)?.statusCode ?? 0, data)
        } catch {
            throw ApiError("Cannot reach the server: \(error.localizedDescription)")
        }
    }

    private func message(_ d: Data, _ status: Int) -> String {
        ((try? JSONSerialization.jsonObject(with: d)) as? [String: Any])?["message"] as? String ?? "Server answered HTTP \(status)"
    }

    private func object(_ d: Data) -> [String: Any] { ((try? JSONSerialization.jsonObject(with: d)) as? [String: Any]) ?? [:] }

    public struct Prelogin { public let salt: String; public let kdf: Account.Kdf }

    public func prelogin(username: String) async throws -> Prelogin {
        let q = username.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? username
        let (s, d) = try await run(request("/api/auth/prelogin?username=\(q)"))
        let j = object(d)
        guard s == 200, let salt = j["salt"] as? String, let m = j["memoryKiB"] as? Int, let i = j["iterations"] as? Int, let p = j["parallelism"] as? Int
        else { throw ApiError(message(d, s)) }
        return Prelogin(salt: salt, kdf: .init(memoryKiB: m, iterations: i, parallelism: p))
    }

    public func login(username: String, authKey: String, deviceName: String) async throws -> (token: String, groupId: String) {
        let (s, d) = try await run(request("/api/auth/login", method: "POST",
                                           json: ["username": username, "authKey": authKey, "deviceName": deviceName, "kind": "other"]))
        let j = object(d)
        guard s == 200, let t = j["token"] as? String, let g = j["groupId"] as? String else { throw ApiError(message(d, s)) }
        return (t, g)
    }

    public func claim(code: String, deviceName: String) async throws -> (token: String, groupId: String) {
        let (s, d) = try await run(request("/api/pair/claim", method: "POST", json: ["code": code, "deviceName": deviceName, "kind": "other"]))
        let j = object(d)
        guard s == 200, let t = j["token"] as? String, let g = j["groupId"] as? String else { throw ApiError(message(d, s)) }
        return (t, g)
    }

    public struct Me { public let username, wrappedAccountKey, groupId, groupName, wrappedGroupKey: String; public var deviceId: String = "" }

    public func me() async throws -> Me {
        let (s, d) = try await run(request("/api/me"))
        if s == 401 { throw ApiError("Signed out", unauthorized: true) }
        let j = object(d)
        guard s == 200, let u = j["username"] as? String, let w = j["wrappedAccountKey"] as? String, let g = j["group"] as? [String: Any],
              let id = g["id"] as? String, let name = g["name"] as? String, let gk = g["wrappedKey"] as? String else { throw ApiError(message(d, s)) }
        return Me(username: u, wrappedAccountKey: w, groupId: id, groupName: name, wrappedGroupKey: gk, deviceId: j["deviceId"] as? String ?? "")
    }

    public struct ServerClip { public let id, payload, createdAt: String }

    public func listClips(limit: Int) async throws -> [ServerClip] {
        let (s, d) = try await run(request("/api/clips?limit=\(limit)"))
        if s == 401 { throw ApiError("Signed out", unauthorized: true) }
        guard s == 200, let arr = (try? JSONSerialization.jsonObject(with: d)) as? [[String: Any]] else { throw ApiError(message(d, s)) }
        return arr.compactMap { o in
            guard let id = o["id"] as? String, let p = o["payload"] as? String, let c = o["createdAt"] as? String else { return nil }
            return ServerClip(id: id, payload: p, createdAt: c)
        }
    }

    /// Posts an encrypted clip. A duplicate id (200) counts as sent.
    public func postClip(id: String, payload: String, createdAt: Date, groupId: String) async throws {
        let (s, d) = try await run(request("/api/clips", method: "POST", json: [
            "id": id, "payload": payload, "createdAt": ISO8601DateFormatter().string(from: createdAt), "groupId": groupId]))
        if s == 401 { throw ApiError("Signed out", unauthorized: true) }
        if s == 409 { throw ApiError("This device moved to another group. Open ClipSync to refresh.") }
        guard s == 201 || s == 200 else { throw ApiError(message(d, s)) }
    }

    public func putBlob(id: String, data: Data) async throws {
        let (s, d) = try await run(request("/api/blobs/\(id)", method: "PUT", body: data, timeout: 120))
        if s == 401 { throw ApiError("Signed out", unauthorized: true) }
        guard s == 201 || s == 200 else { throw ApiError(message(d, s)) }
    }

    public func getBlob(id: String, maxBytes: Int64) async throws -> Data {
        let (s, d) = try await run(request("/api/blobs/\(id)", timeout: 120))
        switch s {
        case 200: guard Int64(d.count) <= maxBytes else { throw ApiError("The file is larger than expected") }; return d
        case 401: throw ApiError("Signed out", unauthorized: true)
        case 404: throw ApiError("The file expired and was removed from the server")
        default: throw ApiError("Server answered HTTP \(s)")
        }
    }
}

// Calls the SDK needs beyond what the iOS app uses.
extension Api {
    /// Creates an account. The caller derived every value from the password; the server sees none of the secrets.
    public func register(username: String, salt: String, authKey: String, wrappedAccountKey: String, groupName: String,
                         wrappedGroupKey: String, deviceName: String) async throws -> (token: String, groupId: String) {
        let (s, d) = try await send("/api/auth/register", method: "POST", json: [
            "username": username, "salt": salt, "authKey": authKey, "wrappedAccountKey": wrappedAccountKey, "groupName": groupName,
            "wrappedGroupKey": wrappedGroupKey, "deviceName": deviceName, "kind": "other"])
        let j = ((try? JSONSerialization.jsonObject(with: d)) as? [String: Any]) ?? [:]
        guard s == 201, let t = j["token"] as? String, let g = j["groupId"] as? String else { throw ApiError(Self.errorText(d, s)) }
        return (t, g)
    }

    /// A one-time code (5 minutes) that another device can claim.
    public func pairStart() async throws -> String {
        let (s, d) = try await send("/api/pair/start", method: "POST", json: nil)
        if s == 401 { throw ApiError("Signed out", unauthorized: true) }
        guard s == 200 || s == 201, let c = ((try? JSONSerialization.jsonObject(with: d)) as? [String: Any])?["code"] as? String else { throw ApiError(Self.errorText(d, s)) }
        return c
    }

    public func deleteDevice(id: String) async throws {
        let (s, d) = try await send("/api/devices/\(id)", method: "DELETE", json: nil)
        if s == 401 { throw ApiError("Signed out", unauthorized: true) }
        guard (200...299).contains(s) else { throw ApiError(Self.errorText(d, s)) }
    }

    private func send(_ path: String, method: String, json: [String: Any]?) async throws -> (Int, Data) {
        var r = URLRequest(url: URL(string: server + path)!, timeoutInterval: 30)
        r.httpMethod = method
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        if let t = token { r.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization") }
        if let json { r.httpBody = try? JSONSerialization.data(withJSONObject: json); r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        do {
            let (data, resp) = try await URLSession.shared.data(for: r)
            return ((resp as? HTTPURLResponse)?.statusCode ?? 0, data)
        } catch { throw ApiError("Cannot reach the server: \(error.localizedDescription)") }
    }

    static func errorText(_ d: Data, _ status: Int) -> String {
        ((try? JSONSerialization.jsonObject(with: d)) as? [String: Any])?["message"] as? String ?? "Server answered HTTP \(status)"
    }
}
