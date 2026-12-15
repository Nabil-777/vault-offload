#if canImport(SwiftUI)
import SwiftUI

@main
public struct VaultOffloadApp: App {
    @StateObject private var viewModel: VaultOffloadViewModel

    public init() {
        let config: AppConfiguration
        do {
            config = try AppConfiguration.load()
        } catch {
            fatalError("VaultOffload failed fail-fast configuration check: \(error.localizedDescription)")
        }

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

        _viewModel = StateObject(
            wrappedValue: VaultOffloadViewModel(
                config: config,
                keychain: keychain,
                googleOAuth: googleOAuth,
                catalog: catalog,
                engine: engine
            )
        )
    }

    public var body: some Scene {
        WindowGroup {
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
}
#endif
