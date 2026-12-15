#if canImport(SwiftUI)
import SwiftUI
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

public struct RecoveryKitSheetView: View {
    @ObservedObject private var vm: VaultOffloadViewModel
    @State private var exportedKey: String = ""
    @State private var importInput: String = ""
    @State private var savedConfirmation: Bool = false
    #if canImport(AuthenticationServices)
    @Environment(\.webAuthenticationSession) private var webAuthSession
    #endif

    public init(viewModel: VaultOffloadViewModel) {
        self.vm = viewModel
    }

    public var body: some View {
        NavigationStack {
            Form {
                Section {
                    HStack {
                        Label("Google Drive (15 GB Free)", systemImage: "externaldrive.badge.icloud")
                        Spacer()
                        Text(vm.googleDriveConnected ? "Connected" : "Not Linked")
                            .font(.subheadline.bold())
                            .foregroundStyle(vm.googleDriveConnected ? .green : .orange)
                    }

                    if vm.googleDriveConnected {
                        Button("Disconnect Google Drive", role: .destructive) {
                            Task { await vm.disconnectGoogleDrive() }
                        }
                    } else {
                        #if canImport(AuthenticationServices)
                        Button {
                            Task { await connectGoogleDrivePKCE() }
                        } label: {
                            Label("Sign In with Google (OAuth2 PKCE)", systemImage: "person.badge.key.fill")
                        }
                        #endif
                    }
                } header: {
                    Text("Cloud Storage Provider (Direct iPhone ↔ Drive)")
                } footer: {
                    Text("Uses least-privilege 'drive.file' + 'drive.appdata' scopes. Refresh token stays inside your iPhone Keychain.")
                }

                Section {
                    if exportedKey.isEmpty {
                        Button {
                            if let key = vm.generateRecoveryKey() {
                                exportedKey = key
                            }
                        } label: {
                            Label("Reveal Recovery Key (Face ID)", systemImage: "faceid")
                        }
                    } else {
                        Text(exportedKey)
                            .font(.system(.footnote, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(.vertical, 6)

                        Toggle("I stored this Recovery Key safely offline", isOn: $savedConfirmation)
                    }
                } header: {
                    Text("Backup Your Zero-Knowledge Key")
                } footer: {
                    Text("Because VaultOffload is 100% on-device Zero-Knowledge, neither Google nor anyone else can decrypt your Vault if you lose this iPhone.")
                }

                Section {
                    TextField("VOF1-XXXXX-XXXXX-...", text: $importInput)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()

                    Button("Restore Vault Key on This iPhone") {
                        if vm.importRecoveryKey(importInput) {
                            importInput = ""
                        }
                    }
                    .disabled(importInput.trimmingCharacters(in: .whitespaces).isEmpty)
                } header: {
                    Text("Moving to a New iPhone?")
                }

                if let banner = vm.statusBanner {
                    Section {
                        Label(banner, systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    }
                }

                if let err = vm.errorMessage {
                    Section {
                        Label(err, systemImage: "exclamationmark.octagon.fill")
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Security & Config")
        }
    }

    #if canImport(AuthenticationServices)
    private func connectGoogleDrivePKCE() async {
        do {
            let authReq = try vm.googleOAuth.buildAuthorizationRequest()
            let callbackURL = try await webAuthSession.authenticate(
                using: authReq.url,
                callbackURLScheme: vm.googleOAuth.reversedClientIDScheme
            )
            try await vm.googleOAuth.completeSignIn(
                callbackURL: callbackURL,
                expectedState: authReq.state,
                codeVerifier: authReq.codeVerifier
            )
            await vm.reloadCatalog()
            vm.statusBanner = "Google Drive connected securely (Keychain PKCE)!"
            vm.errorMessage = nil
        } catch {
            vm.errorMessage = error.localizedDescription
        }
    }
    #endif
}
#endif
