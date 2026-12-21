import SwiftUI
import ClipSyncCore
import UniformTypeIdentifiers

struct HomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var picking = false
    @State private var shareItem: ShareFile?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Circle().fill(.green).frame(width: 9, height: 9)
                            Text("Connected").font(.headline)
                            Spacer()
                            Text(model.store.groupName).foregroundStyle(.secondary)
                        }
                        Text("Signed in as \(model.store.username) on \(model.store.server.replacingOccurrences(of: "https://", with: ""))").font(.subheadline).foregroundStyle(.secondary)
                        if !model.status.isEmpty { Text(model.status).font(.footnote).foregroundStyle(.secondary) }
                    }
                }
                Section {
                    HStack(spacing: 10) {
                        Button { Task { await model.sendClipboard() } } label: { Label("Send Clipboard", systemImage: "doc.on.doc").frame(maxWidth: .infinity, minHeight: 36) }
                            .buttonStyle(.borderedProminent)
                        Button { picking = true } label: { Label("Send File", systemImage: "doc").frame(maxWidth: .infinity, minHeight: 36) }
                            .buttonStyle(.bordered)
                    }
                    .listRowBackground(Color.clear).listRowInsets(EdgeInsets())
                }
                if model.store.showRecent {
                    Section("Recent") {
                        if model.clips.isEmpty { Text("Nothing yet").foregroundStyle(.secondary) }
                        ForEach(model.clips) { clip in ClipRow(clip: clip, shareItem: $shareItem) }
                    }
                }
                Section {
                    Text("iOS does not allow background clipboard access. Tap Send Clipboard, use Share → ClipSync, or the Shortcuts action. Items from other devices appear here and can be copied with one tap.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("ClipSync")
            .refreshable { await model.reload() }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.item]) { r in
                if case .success(let url) = r { Task { await model.send(fileAt: url) } }
            }
            .sheet(item: $shareItem) { ShareSheet(url: $0.url) }
            .alert("Send what you copied?", isPresented: Binding(get: { model.offerClipboard != nil }, set: { if !$0 { model.offerClipboard = nil } })) {
                Button("Send") { if let s = model.offerClipboard { Task { await model.send(text: s) } } }
                Button("Not now", role: .cancel) { UserDefaults.standard.set(model.offerClipboard.map(AppModel.digest), forKey: "lastSent"); model.offerClipboard = nil }
            } message: { Text(String((model.offerClipboard ?? "").prefix(200))) }
        }
    }
}

struct ShareFile: Identifiable { let id = UUID(); let url: URL }

struct ClipRow: View {
    @EnvironmentObject var model: AppModel
    let clip: Clip
    @Binding var shareItem: ShareFile?
    @State private var note: String?

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: icon).foregroundStyle(Color.accentColor).frame(width: 36, height: 36)
                .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            VStack(alignment: .leading, spacing: 2) {
                Text(title).lineLimit(1)
                Text(note ?? subtitle).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Button(action: act) { Text(actionName).font(.subheadline.weight(.semibold)) }.buttonStyle(.borderless)
        }
    }

    var icon: String { switch clip.kind { case .text: "textformat"; case .image: "photo"; case .file: "doc" } }
    var actionName: String { if case .file = clip.kind { "Save" } else { "Copy" } }
    var title: String {
        switch clip.kind {
        case .text(let t): return t.replacingOccurrences(of: "\n", with: " ")
        case .image: return "Image"
        case .file(let m): return FileNames.safe(m.name)
        }
    }
    var subtitle: String {
        let when = clip.createdAt.formatted(.relative(presentation: .named))
        switch clip.kind {
        case .text: return "Text · \(when)"
        case .image(let m): return "\(m.w)×\(m.h) · \(when)"
        case .file(let m): return "\(ByteCountFormatter.string(fromByteCount: m.size, countStyle: .file)) · \(when)"
        }
    }

    func act() {
        Task {
            do {
                switch clip.kind {
                case .text(let t): UIPasteboard.general.string = t; note = "Copied ✓"
                case .image(let m):
                    let data = try await model.sync.download(blobId: m.blob, maxBytes: Blob.maxImageBytes)
                    if let img = UIImage(data: data) { UIPasteboard.general.image = img; note = "Copied ✓" } else { note = "Could not open the image" }
                case .file(let m):
                    let data = try await model.sync.download(blobId: m.blob, maxBytes: Blob.maxFileBytes)
                    // a fresh folder per file, so two files with the same name never overwrite each other
                    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                    let url = dir.appendingPathComponent(FileNames.safe(m.name))
                    try data.write(to: url)
                    shareItem = ShareFile(url: url)
                }
            } catch { note = error.localizedDescription }
        }
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> UIActivityViewController { UIActivityViewController(activityItems: [url], applicationActivities: nil) }
    func updateUIViewController(_ vc: UIActivityViewController, context: Context) {}
}
