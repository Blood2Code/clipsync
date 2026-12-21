import SwiftUI
import ClipSyncCore

struct SignInView: View {
    @EnvironmentObject var model: AppModel
    @State private var username = ""
    @State private var password = ""
    @State private var server = "https://clipboard.joinlab.uz"
    @State private var error: String?
    @State private var scanning = false
    @State private var pending: Session.PairingLink?

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Image(systemName: "doc.on.clipboard.fill")
                    .font(.system(size: 36)).foregroundStyle(.white)
                    .frame(width: 72, height: 72).background(Color.accentColor, in: RoundedRectangle(cornerRadius: 17))
                    .padding(.top, 48)
                Text("ClipSync").font(.largeTitle.bold())
                Text("Your clipboard on every device, end-to-end encrypted.")
                    .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)

                VStack(spacing: 0) {
                    TextField("Username", text: $username).textContentType(.username).textInputAutocapitalization(.never).autocorrectionDisabled().padding(12)
                    Divider().padding(.leading, 12)
                    SecureField("Password", text: $password).textContentType(.password).padding(12)
                }
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))

                if let error { Text(error).font(.footnote).foregroundStyle(.red).multilineTextAlignment(.center) }

                Button {
                    Task { error = await model.signIn(server: server, username: username, password: password) }
                } label: {
                    HStack { if model.busy { ProgressView().tint(.white) }; Text("Sign In").bold() }.frame(maxWidth: .infinity, minHeight: 50)
                }
                .buttonStyle(.borderedProminent).disabled(model.busy || username.isEmpty || password.isEmpty)

                Button("Scan a pairing QR code") { scanning = true }.padding(.top, 4)

                Text("Server: \(server.replacingOccurrences(of: "https://", with: ""))").font(.footnote).foregroundStyle(.secondary).padding(.top, 24)
            }
            .padding(.horizontal, 20)
        }
        .background(Color(.systemGroupedBackground))
        .sheet(isPresented: $scanning) {
            QRScannerView { code in
                scanning = false
                do { pending = try Session.parsePairing(code) } catch { self.error = error.localizedDescription }
            }
            .ignoresSafeArea()
        }
        .alert("Sign in to \(pending?.host ?? "")?", isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } })) {
            Button("Sign In") { if let p = pending { Task { error = await model.pair(p) } } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(pending?.host == "clipboard.joinlab.uz" ? "This QR comes from the ClipSync server." : "This is NOT the default server. Continue only if you set this server up yourself.")
        }
    }
}
