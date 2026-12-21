import SwiftUI
import ClipSyncCore

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var checkOnLaunch = Store().checkOnLaunch
    @State private var showRecent = Store().showRecent
    @State private var confirmSignOut = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Sharing") {
                    Toggle(isOn: $checkOnLaunch) { VStack(alignment: .leading) { Text("Paste prompt at launch"); Text("Check the clipboard when ClipSync opens and offer to send it").font(.footnote).foregroundStyle(.secondary) } }
                        .onChange(of: checkOnLaunch) { model.store.checkOnLaunch = $0 }
                    Toggle(isOn: $showRecent) { VStack(alignment: .leading) { Text("Show recent clips"); Text("Keep a list of what other devices sent").font(.footnote).foregroundStyle(.secondary) } }
                        .onChange(of: showRecent) { model.store.showRecent = $0; Task { await model.reload() } }
                }
                Section("Shortcuts") {
                    Text("Open the Shortcuts app, tap + and add “Send Clipboard” from ClipSync. Then assign it to Back Tap (Settings → Accessibility → Touch → Back Tap) or the Action Button.").font(.footnote).foregroundStyle(.secondary)
                    Text("Share Sheet: ClipSync appears in Share for text, links, images and files.").font(.footnote).foregroundStyle(.secondary)
                }
                Section("Account") {
                    LabeledContent(model.store.username, value: "Group: \(model.store.groupName)")
                    LabeledContent("Server", value: model.store.server.replacingOccurrences(of: "https://", with: ""))
                    Button("Sign Out", role: .destructive) { confirmSignOut = true }
                }
            }
            .navigationTitle("Settings")
            .confirmationDialog("Sign out of ClipSync on this iPhone?", isPresented: $confirmSignOut, titleVisibility: .visible) {
                Button("Sign Out", role: .destructive) { model.signOut() }
            }
        }
    }
}
