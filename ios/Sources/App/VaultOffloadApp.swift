#if canImport(SwiftUI)
import SwiftUI

@main
public struct VaultOffloadApp: App {
    private let viewModel: VaultOffloadViewModel?
    private let startupError: String?

    public init() {
        do {
            let config = try AppConfiguration.load()
            let keychain = KeychainManager(serviceName: config.keychainServiceName)
            let googleOAuth = GoogleOAuthManager(
                clientID: config.googleIOSClientID,
                keychainService: config.keychainServiceName
            )
            let driveProvider = GoogleDriveProvider(oauth: googleOAuth)
            let catalog = LocalCatalogStore()
            let engine = OnDeviceOffloadEngine(
                config: config,
                provider: driveProvider,
                catalog: catalog,
                keychain: keychain
            )
            self.viewModel = VaultOffloadViewModel(
                config: config,
                keychain: keychain,
                googleOAuth: googleOAuth,
                catalog: catalog,
                engine: engine
            )
            self.startupError = nil
        } catch {
            self.viewModel = nil
            self.startupError = error.localizedDescription
        }
    }

    public var body: some Scene {
        WindowGroup {
            if let viewModel {
                MainTabView(viewModel: viewModel)
            } else {
                NavigationStack {
                    ContentUnavailableView(
                        "Configuration Error",
                        systemImage: "exclamationmark.triangle.fill",
                        description: Text(startupError ?? "Unknown configuration failure.")
                    )
                    .navigationTitle("VaultOffload")
                }
            }
        }
    }
}

private struct MainTabView: View {
    @ObservedObject var viewModel: VaultOffloadViewModel

    var body: some View {
        TabView {
            StorageDashboardView(viewModel: viewModel)
                .tabItem {
                    Label("Storage", systemImage: "internaldrive")
                }

            CloudVaultBrowserView(viewModel: viewModel)
                .tabItem {
                    Label("Cloud Vault", systemImage: "lock.icloud")
                }

            RecoveryKitSheetView(viewModel: viewModel)
                .tabItem {
                    Label("Security", systemImage: "key.fill")
                }
        }
    }
}
#endif
