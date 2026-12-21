import AppIntents
import UIKit
import ClipSyncCore

/// "Send Clipboard" for the Shortcuts app, Back Tap, the Action Button and Siri.
struct SendClipboardIntent: AppIntent {
    static var title: LocalizedStringResource = "Send Clipboard"
    static var description = IntentDescription("Encrypts the text on the clipboard and sends it to your other devices.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        guard let text = UIPasteboard.general.string, !text.isEmpty else { return .result(dialog: "The clipboard has no text.") }
        do {
            try await Sync().sendText(text)
            return .result(dialog: "Sent to your devices.")
        } catch {
            return .result(dialog: IntentDialog(stringLiteral: error.localizedDescription))
        }
    }
}

struct ClipSyncShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: SendClipboardIntent(), phrases: ["Send clipboard with \(.applicationName)"], shortTitle: "Send Clipboard", systemImageName: "doc.on.clipboard")
    }
}
