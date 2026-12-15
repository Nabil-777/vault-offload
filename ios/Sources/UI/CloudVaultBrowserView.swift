#if canImport(SwiftUI)
import SwiftUI

public struct CloudVaultBrowserView: View {
    @ObservedObject private var vm: VaultOffloadViewModel
    @State private var filterMode: EncryptionMode? = nil

    public init(viewModel: VaultOffloadViewModel) {
        self.vm = viewModel
    }

    private var filteredItems: [OffloadedItemSummary] {
        guard let filterMode else { return vm.offloadedItems }
        return vm.offloadedItems.filter { $0.encryptionMode == filterMode }
    }

    public var body: some View {
        NavigationStack {
            Group {
                if filteredItems.isEmpty {
                    ContentUnavailableView(
                        "No Offloaded Files Yet",
                        systemImage: "externaldrive.badge.icloud",
                        description: Text("Offloaded photos & videos from your iPhone appear here ready for 1-tap SHA-256 verified Restore.")
                    )
                } else {
                    List(filteredItems) { item in
                        HStack(spacing: 12) {
                            Image(systemName: item.encryptionMode == .vaultE2EE ? "lock.doc.fill" : "photo.fill")
                                .font(.title2)
                                .foregroundStyle(item.encryptionMode == .vaultE2EE ? .green : .blue)

                            VStack(alignment: .leading, spacing: 4) {
                                Text(item.displayTitle)
                                    .font(.headline)
                                    .lineLimit(1)
                                HStack(spacing: 8) {
                                    Text(ByteCountFormatter.string(fromByteCount: item.byteSize, countStyle: .file))
                                    Text("•")
                                    Text(item.providerName)
                                    if item.verifiedSHA256 {
                                        Image(systemName: "checkmark.shield.fill")
                                            .foregroundStyle(.green)
                                    }
                                }
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            }

                            Spacer()

                            #if canImport(Photos)
                            Button("Restore") {
                                Task { await vm.restoreItem(item) }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(vm.isBusy)
                            #endif
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .navigationTitle("Cloud Vault")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        Task { await vm.syncCatalogFromGoogleDrive() }
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath.icloud")
                    }
                    .disabled(vm.isBusy || !vm.googleDriveConnected)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu("Filter", systemImage: "line.3.horizontal.decrease.circle") {
                        Button("All Modes") { filterMode = nil }
                        Button("Encrypted Vault (E2EE)") { filterMode = .vaultE2EE }
                        Button("Direct Readable") { filterMode = .directReadable }
                    }
                }
            }
        }
    }
}
#endif
