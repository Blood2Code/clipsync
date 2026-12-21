import Foundation
import Security

/// Everything the Share extension needs (server, group, token, keys) lives in the Keychain: a free Apple ID cannot use
/// App Groups, and the Keychain access group is the only thing the app and the extension share (see ios/README.md).
/// App-only preferences stay in ordinary UserDefaults.
public final class Store {
    private let defaults = UserDefaults.standard
    private let service = "uz.joinlab.clipsync"

    public init() {}

    private func text(_ key: String) -> String? { secret(key).flatMap { String(data: $0, encoding: .utf8) } }
    private func setText(_ key: String, _ v: String) { setSecret(key, Data(v.utf8)) }

    public var isSignedIn: Bool { token != nil && groupKey != nil }
    public var server: String { get { text("server") ?? "https://clipboard.joinlab.uz" } set { setText("server", newValue) } }
    public var username: String { get { text("username") ?? "" } set { setText("username", newValue) } }
    public var groupId: String { get { text("groupId") ?? "" } set { setText("groupId", newValue) } }
    public var groupName: String { get { text("groupName") ?? "" } set { setText("groupName", newValue) } }
    public var checkOnLaunch: Bool { get { defaults.object(forKey: "checkOnLaunch") as? Bool ?? true } set { defaults.set(newValue, forKey: "checkOnLaunch") } }
    public var showRecent: Bool { get { defaults.object(forKey: "showRecent") as? Bool ?? true } set { defaults.set(newValue, forKey: "showRecent") } }

    public var token: String? { secret("token").flatMap { String(data: $0, encoding: .utf8) } }
    public var groupKey: Data? { secret("groupKey") }
    public var accountKey: Data? { secret("accountKey") }

    public func save(_ s: SignedIn) {
        server = s.server; username = s.username; groupId = s.groupId; groupName = s.groupName
        setSecret("token", Data(s.token.utf8)); setSecret("groupKey", s.groupKey); setSecret("accountKey", s.accountKey)
    }

    public func updateGroup(key: Data, id: String, name: String) { setSecret("groupKey", key); groupId = id; groupName = name }

    public func signOut() { for k in ["token", "groupKey", "accountKey"] { setSecret(k, nil) }; groupId = ""; groupName = "" }

    private func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }

    private func secret(_ account: String) -> Data? {
        var q = query(account); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    private func setSecret(_ account: String, _ value: Data?) {
        SecItemDelete(query(account) as CFDictionary)
        guard let value else { return }
        var q = query(account)
        q[kSecValueData as String] = value
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock // the Share extension may run while the phone is locked
        SecItemAdd(q as CFDictionary, nil)
    }
}
