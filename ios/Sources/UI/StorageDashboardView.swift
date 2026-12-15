#if canImport(SwiftUI)
import SwiftUI

public struct StorageDashboardView: View {
    @ObservedObject private var vm: VaultOffloadViewModel

    public init(viewModel: VaultOffloadViewModel) {
        self.vm = viewModel
    }

    public var body: some View {
        NavigationStack {
            List {
                storageOverviewSection
                hybridEncryptionSection
                heavyMediaSection
                safetyGateSection
            }
            .navigationTitle("iPhone Storage")
            .task {
                await vm.reloadCatalog()
            }
            .refreshable {
                vm.refreshDeviceStorage()
                await vm.reloadCatalog()
            }
        }
    }

    private var storageOverviewSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("Device Storage", systemImage: "iphone")
                        .font(.headline)
                    Spacer()
                    Text("\(Int(vm.storage.usedRatio * 100))% Used")
                        .font(.subheadline.bold())
                        .foregroundStyle(vm.storage.usedRatio > 0.85 ? .red : .blue)
                }

                ProgressView(value: vm.storage.usedRatio)
                    .tint(vm.storage.usedRatio > 0.85 ? .red : .blue)

                HStack {
                    Text("Free: \(formatBytes(vm.storage.availableBytes))")
                    Spacer()
                    Text("Offloaded: \(formatBytes(vm.totalReclaimedBytes))")
                        .foregroundStyle(.green)
                }
                .font(.caption)
                .foregroundStyle(.secondary)

                if let progress = vm.activeProgress {
                    ProgressView(value: progress) {
                        Text("Transferring & Verifying SHA-256...")
                            .font(.caption)
                    }
                    .tint(.green)
                }
            }
            .padding(.vertical, 4)

            if let banner = vm.statusBanner {
                Label(banner, systemImage: "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(.green)
            }
            if let err = vm.errorMessage {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        } header: {
            Text("Storage Health (Zero-Server Standalone)")
        }
    }

    private var hybridEncryptionSection: some View {
        Section {
            Picker("Encryption Mode", selection: $vm.selectedEncryptionMode) {
                Text("Vault E2EE (AES-256)").tag(EncryptionMode.vaultE2EE)
                Text("Direct Readable").tag(EncryptionMode.directReadable)
            }
            .pickerStyle(.segmented)

            HStack(alignment: .top, spacing: 10) {
                Image(systemName: vm.selectedEncryptionMode == .vaultE2EE ? "lock.shield.fill" : "icloud.and.arrow.up")
                    .foregroundStyle(vm.selectedEncryptionMode == .vaultE2EE ? .green : .blue)
                Text(
                    vm.selectedEncryptionMode == .vaultE2EE
                        ? "Zero-Knowledge: Encrypted on iPhone with AES-256-GCM before upload. Google Drive only stores opaque .vof ciphertext."
                        : "Direct Readable: Uploaded over TLS 1.3 + OAuth2. Media remains directly viewable inside Google Drive under VaultOffload/DirectMedia."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        } header: {
            Text("Hybrid Security Mode")
        }
    }

    private var heavyMediaSection: some View {
        Section {
            #if canImport(Photos)
            Button {
                Task { await vm.scanHeavyMedia() }
            } label: {
                Label("Scan Heavy Photos & Videos", systemImage: "magnifyingglass.circle.fill")
            }
            .disabled(vm.isBusy)

            ForEach(vm.heavyCandidates) { candidate in
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(candidate.originalFilename)
                            .font(.subheadline.bold())
                            .lineLimit(1)
                        Text("\(formatBytes(candidate.byteSize)) • \(candidate.mediaType.capitalized)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Offload") {
                        Task { await vm.offloadCandidate(candidate) }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(vm.isBusy)
                }
            }
            #endif
        } header: {
            Text("Reclaim iPhone Space")
        }
    }

    private var safetyGateSection: some View {
        Section {
            Label("Direct iPhone ↔ Google Drive (No Server)", systemImage: "checkmark.seal.fill")
                .foregroundStyle(.green)
            Label("SHA-256 Cloud Integrity Verification", systemImage: "checkmark.seal.fill")
                .foregroundStyle(.green)
            Label("Apple Recently Deleted 30-Day Safety Net", systemImage: "checkmark.seal.fill")
                .foregroundStyle(.green)
        } header: {
            Text("3-Step Offload Safety Gate (Locked)")
        } footer: {
            Text("VaultOffload never deletes a photo or video from your iPhone until Google Drive confirms the exact SHA-256 checksum.")
        }
    }

    private func formatBytes(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }
}
#endif
