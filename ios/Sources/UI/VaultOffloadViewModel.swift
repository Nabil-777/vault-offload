import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

public struct OffloadedItemSummary: Identifiable, Sendable {
    public let id: String
    public let recordUUID: UUID
    public let displayTitle: String
    public let mediaType: String
    public let byteSize: Int64
    public let encryptionMode: EncryptionMode
    public let providerName: String
    public let status: String
    public let verifiedSHA256: Bool
}

public struct DeviceStorageSnapshot: Sendable {
    public let totalBytes: Int64
    public let availableBytes: Int64

    public var usedBytes: Int64 { max(0, totalBytes - availableBytes) }
    public var usedRatio: Double {
        guard totalBytes > 0 else { return 0 }
        return Double(usedBytes) / Double(totalBytes)
    }

    public static func currentDevice() -> DeviceStorageSnapshot {
        let homeURL = URL(fileURLWithPath: NSHomeDirectory())
        let values = try? homeURL.resourceValues(forKeys: [
            .volumeTotalCapacityKey,
            .volumeAvailableCapacityForImportantUsageKey,
        ])
        let total = Int64(values?.volumeTotalCapacity ?? 128_000_000_000)
        let free = values?.volumeAvailableCapacityForImportantUsage ?? 12_000_000_000
        return DeviceStorageSnapshot(totalBytes: total, availableBytes: free)
    }
}

@MainActor
public final class VaultOffloadViewModel: ObservableObject {
    @Published public var storage: DeviceStorageSnapshot = .currentDevice()
    @Published public var selectedEncryptionMode: EncryptionMode
    @Published public var wifiOnlyEnabled: Bool = true
    @Published public var googleDriveConnected: Bool = false
    @Published public var offloadedItems: [OffloadedItemSummary] = []
    #if canImport(Photos)
    @Published public var heavyCandidates: [OffloadCandidate] = []
    #endif
    @Published public var activeProgress: Double?
    @Published public var isBusy: Bool = false
    @Published public var statusBanner: String?
    @Published public var errorMessage: String?

    public let config: AppConfiguration
    public let keychain: KeychainManager
    public let recoveryKit: RecoveryKitManager
    public let googleOAuth: GoogleOAuthManager
    public let catalog: LocalCatalogStore
    public let engine: OnDeviceOffloadEngine
    #if canImport(Photos)
    public let photoScanner: PhotoLibraryScanner
    #endif

    public init(
        config: AppConfiguration,
        keychain: KeychainManager,
        googleOAuth: GoogleOAuthManager,
        catalog: LocalCatalogStore,
        engine: OnDeviceOffloadEngine,
        recoveryKit: RecoveryKitManager = RecoveryKitManager()
    ) {
        self.config = config
        self.keychain = keychain
        self.googleOAuth = googleOAuth
        self.catalog = catalog
        self.engine = engine
        self.recoveryKit = recoveryKit
        #if canImport(Photos)
        self.photoScanner = PhotoLibraryScanner()
        #endif
        self.selectedEncryptionMode = config.defaultEncryptionMode
        self.googleDriveConnected = googleOAuth.isConnected()
    }

    public var totalReclaimedBytes: Int64 {
        offloadedItems.reduce(0) { $0 + $1.byteSize }
    }

    public func refreshDeviceStorage() {
        storage = .currentDevice()
    }

    public func reloadCatalog() async {
        let records = await catalog.allRecords()
        offloadedItems = records.map { rec in
            OffloadedItemSummary(
                id: rec.id.uuidString,
                recordUUID: rec.id,
                displayTitle: rec.originalFilename,
                mediaType: rec.mediaType,
                byteSize: rec.byteSize,
                encryptionMode: rec.encryptionMode,
                providerName: "Google Drive",
                status: rec.status.rawValue,
                verifiedSHA256: rec.verifiedAt != nil
            )
        }
        googleDriveConnected = googleOAuth.isConnected()
    }

    #if canImport(Photos)
    public func scanHeavyMedia() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        heavyCandidates = await photoScanner.scanHeavyAssets(minFileSizeMB: 10, olderThanDays: 0)
        statusBanner = "Found \(heavyCandidates.count) heavy photos/videos ready to offload."
    }

    public func offloadCandidate(_ candidate: OffloadCandidate) async {
        guard googleDriveConnected else {
            errorMessage = "Connect Google Drive first in the Security tab."
            return
        }
        isBusy = true
        errorMessage = nil
        activeProgress = 0
        defer {
            isBusy = false
            activeProgress = nil
        }

        do {
            let exportedURL = try await photoScanner.exportOriginalAsset(localIdentifier: candidate.id)
            defer { try? FileManager.default.removeItem(at: exportedURL) }

            let candidateID = candidate.id
            let scanner = photoScanner
            _ = try await engine.offloadFile(
                localURL: exportedURL,
                localAssetID: candidateID,
                originalFilename: candidate.originalFilename,
                mediaType: candidate.mediaType,
                encryptionMode: selectedEncryptionMode,
                onProgress: { [weak self] pct in
                    Task { @MainActor in self?.activeProgress = pct }
                },
                onSafeToDeleteLocal: { @Sendable in
                    try await scanner.deleteVerifiedLocalAssets(localIdentifiers: [candidateID])
                }
            )
            heavyCandidates.removeAll { $0.id == candidate.id }
            refreshDeviceStorage()
            await reloadCatalog()
            statusBanner = "Verified in Google Drive & freed \(ByteCountFormatter.string(fromByteCount: candidate.byteSize, countStyle: .file)) on iPhone!"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func restoreItem(_ item: OffloadedItemSummary) async {
        isBusy = true
        errorMessage = nil
        activeProgress = 0
        defer {
            isBusy = false
            activeProgress = nil
        }

        do {
            guard let record = await catalog.record(id: item.recordUUID) else {
                errorMessage = "Asset record not found in local catalog."
                return
            }
            let destURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("restored-\(record.id.uuidString)-\(record.originalFilename)")
            defer { try? FileManager.default.removeItem(at: destURL) }

            _ = try await engine.restoreAsset(record: record, to: destURL) { [weak self] pct in
                Task { @MainActor in self?.activeProgress = pct }
            }
            try await photoScanner.restoreFileToPhotoLibrary(
                fileURL: destURL,
                isVideo: record.mediaType == "video"
            )
            statusBanner = "Restored '\(record.originalFilename)' back to your iPhone Photos (SHA-256 verified)!"
        } catch {
            errorMessage = error.localizedDescription
        }
    }
    #endif

    public func syncCatalogFromGoogleDrive() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            try await engine.restoreCatalogFromCloud()
            await reloadCatalog()
            statusBanner = "Synced encrypted Vault catalog from Google Drive."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func disconnectGoogleDrive() async {
        await googleOAuth.disconnect()
        googleDriveConnected = false
        statusBanner = "Google Drive disconnected from this iPhone."
    }

    public func generateRecoveryKey() -> String? {
        do {
            let key = try keychain.getOrCreateMasterKey(requireBiometry: true)
            return recoveryKit.exportRecoveryKey(from: key)
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    public func importRecoveryKey(_ rawKey: String) -> Bool {
        do {
            try recoveryKit.restoreIntoKeychain(
                recoveryKey: rawKey,
                keychain: keychain,
                requireBiometry: true
            )
            statusBanner = "Vault Master Key restored into Keychain (Face ID protected)."
            errorMessage = nil
            return true
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }
}
