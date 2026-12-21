import SwiftUI
import UniformTypeIdentifiers
import CryptoKit
import ClipSyncCore

@main
struct ClipSyncApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            Group {
                if model.signedIn { MainTabs() } else { SignInView() }
            }
            .environmentObject(model)
            .task { await model.refreshAfterLaunch() }
        }
    }
}

/// Shared state. Everything slow runs in Tasks; the views only read these published values.
@MainActor
final class AppModel: ObservableObject {
    let store = Store()
    @Published var signedIn: Bool
    @Published var clips: [Clip] = []
    @Published var status = ""
    @Published var busy = false
    @Published var offerClipboard: String?   // text found on the clipboard at launch

    init() { signedIn = store.isSignedIn }

    var sync: Sync { Sync(store: store) }

    func signIn(server: String, username: String, password: String) async -> String? {
        busy = true; defer { busy = false }
        do {
            let s = try await Session.signIn(server: server, username: username.trimmingCharacters(in: .whitespaces), password: password, deviceName: Self.deviceName)
            store.save(s); signedIn = true
            return nil
        } catch { return error.localizedDescription }
    }

    func pair(_ link: Session.PairingLink) async -> String? {
        busy = true; defer { busy = false }
        do { store.save(try await Session.pair(link, deviceName: Self.deviceName)); signedIn = true; return nil }
        catch { return error.localizedDescription }
    }

    /// Only a hash of what was sent is remembered (a copied password must not sit in plain preferences).
    static func digest(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }

    func signOut() { UserDefaults.standard.removeObject(forKey: "lastSent"); store.signOut(); clips = []; signedIn = false }

    static var deviceName: String { UIDevice.current.name.isEmpty ? "iPhone" : UIDevice.current.name }

    func refreshAfterLaunch() async {
        guard signedIn else { return }
        try? await sync.refreshGroup()
        await reload()
        // iOS shows its own "pasted from" banner when the clipboard is read; only read it when the user asked for it
        if store.checkOnLaunch, UIPasteboard.general.hasStrings, let s = UIPasteboard.general.string, !s.isEmpty,
           Self.digest(s) != UserDefaults.standard.string(forKey: "lastSent") { offerClipboard = s }
    }

    func reload() async {
        guard signedIn, store.showRecent else { return }
        do { clips = try await sync.recent() }
        catch let e as ApiError where e.unauthorized { signOut() }
        catch { status = error.localizedDescription }
    }

    func sendClipboard() async {
        guard let s = UIPasteboard.general.string, !s.isEmpty else { status = "The clipboard has no text"; return }
        await send(text: s)
    }

    func send(text: String) async {
        busy = true; defer { busy = false }
        do { try await sync.sendText(text); UserDefaults.standard.set(Self.digest(text), forKey: "lastSent"); status = "Sent ✓"; offerClipboard = nil; await reload() }
        catch { status = error.localizedDescription }
    }

    func send(fileAt url: URL) async {
        busy = true; defer { busy = false }
        let scoped = url.startAccessingSecurityScopedResource(); defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let size = (try url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(Int64.init) ?? 0
            guard size <= Blob.maxFileBytes else { status = "Files up to 25 MB can be sent"; return }
            let mime = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
            try await sync.sendFile(data: Data(contentsOf: url), name: url.lastPathComponent, mime: mime)
            status = "Sent ✓"; await reload()
        } catch { status = error.localizedDescription }
    }
}
