import UIKit
import SwiftUI
import UniformTypeIdentifiers
import ClipSyncCore

/// Share → ClipSync: text, links, images and files from any app. Encrypted on the phone, then sent.
final class ShareViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        let host = UIHostingController(rootView: ShareView(items: (extensionContext?.inputItems as? [NSExtensionItem]) ?? [],
                                                          finish: { [weak self] in self?.extensionContext?.completeRequest(returningItems: nil) },
                                                          cancel: { [weak self] in self?.extensionContext?.cancelRequest(withError: NSError(domain: "ClipSync", code: 0)) }))
        addChild(host); view.addSubview(host.view); host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]; host.didMove(toParent: self)
    }
}

struct ShareView: View {
    let items: [NSExtensionItem]
    let finish: () -> Void
    let cancel: () -> Void
    @State private var preview = "Reading…"
    @State private var payload: Payload?
    @State private var error: String?
    @State private var sending = false
    private let store = Store()

    enum Payload { case text(String), file(Data, String, String) }

    var body: some View {
        NavigationStack {
            Form {
                if !store.isSignedIn {
                    Text("Open ClipSync and sign in first. If you already did, this build cannot share the sign-in with the extension (a free Apple ID limitation).").foregroundStyle(.secondary)
                } else {
                    Section("Sending") { Text(preview).lineLimit(6) }
                    Section { LabeledContent("To", value: store.groupName) } footer: { Text("Encrypted on this iPhone before it leaves.") }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("ClipSync").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel", action: cancel) }
                ToolbarItem(placement: .confirmationAction) {
                    if sending { ProgressView() } else { Button("Send", action: send).bold().disabled(payload == nil || !store.isSignedIn) }
                }
            }
        }
        .task { await load() }
    }

    func send() {
        guard let payload else { return }
        sending = true
        Task {
            do {
                switch payload {
                case .text(let t): try await Sync(store: store).sendText(t)
                case .file(let d, let n, let m): try await Sync(store: store).sendFile(data: d, name: n, mime: m)
                }
                finish()
            } catch { self.error = error.localizedDescription; sending = false }
        }
    }

    func load() async {
        let providers = items.flatMap { $0.attachments ?? [] }
        // a link wins over plain text; then images, then any file
        for type in [UTType.url, .plainText, .image, .data] {
            guard let p = providers.first(where: { $0.hasItemConformingToTypeIdentifier(type.identifier) }) else { continue }
            do {
                let item = try await p.loadItem(forTypeIdentifier: type.identifier)
                if let url = item as? URL, !url.isFileURL { payload = .text(url.absoluteString); preview = url.absoluteString; return }
                if let s = item as? String { payload = .text(s); preview = s; return }
                if let url = item as? URL {
                    let data = try Data(contentsOf: url)
                    guard Int64(data.count) <= Blob.maxFileBytes else { error = "Files up to 25 MB can be sent"; return }
                    let mime = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "application/octet-stream"
                    payload = .file(data, url.lastPathComponent, mime); preview = "\(url.lastPathComponent) · \(ByteCountFormatter.string(fromByteCount: Int64(data.count), countStyle: .file))"; return
                }
                if let img = item as? UIImage, let data = img.jpegData(compressionQuality: 0.9) {
                    payload = .file(data, "image.jpg", "image/jpeg"); preview = "Image"; return
                }
            } catch { self.error = error.localizedDescription }
        }
        if payload == nil && error == nil { error = "Nothing to send here" }
    }
}
