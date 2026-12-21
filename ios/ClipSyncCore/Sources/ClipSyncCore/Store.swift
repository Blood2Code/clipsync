import Foundation
import Security

/// Settings in the shared app-group defaults, secrets (token, keys) in the Keychain. The app and the Share
/// extension both read this: they must carry the same App Group and Keychain access group (see ios/README.md).
public final class Store {
    public static let appGroup = "group.uz.joinlab.clipsync"
    private let defaults: UserDefaults
    private let service = "uz.joinlab.clipsync"

    public init() { defaults = UserDefaults(suiteName: Store.appGroup) ?? .standard }

    public var isSignedIn: Bool { token != nil && groupKey != nil }
    public var server: String { get { defaults.string(forKey: "server") ?? "https://clipboard.joinlab.uz" } set { defaults.set(newValue, forKey: "server") } }
    public var username: String { get { defaults.string(forKey: "username") ?? "" } set { defaults.set(newValue, forKey: "username") } }
    public var groupId: String { get { defaults.string(forKey: "groupId") ?? "" } set { defaults.set(newValue, forKey: "groupId") } }
    public var groupName: String { get { defaults.string(forKey: "groupName") ?? "" } set { defaults.set(newValue, forKey: "groupName") } }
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
