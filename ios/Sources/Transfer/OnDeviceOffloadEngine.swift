import CryptoKit
import Foundation

public enum OnDeviceOffloadError: Error, LocalizedError {
    case cloudTrashed
    case integrityMismatch(expectedSHA: String, actualSHA: String, expectedSize: Int64, actualSize: Int64)
    case safetyGateViolation
    case missingCloudFileID
    case restoreChecksumMismatch

    public var errorDescription: String? {
        switch self {
        case .cloudTrashed:
            return "Cloud object is in trash; local iPhone deletion blocked."
        case .integrityMismatch:
            return "Cloud SHA-256 or byte size mismatch. Local iPhone file deletion blocked."
        case .safetyGateViolation:
            return "Cannot mark file offloaded before cloud SHA-256 verification succeeds."
        case .missingCloudFileID:
            return "Asset has no verified cloud file ID to restore from."
        case .restoreChecksumMismatch:
            return "Downloaded cloud file failed SHA-256 integrity verification."
        }
    }
}

/// 100% Standalone On-Device Offload & Restore Engine (Zero External Server!).
///
/// Runs the full orchestrator state machine directly inside the iPhone app:
/// 1. Encrypts locally with AES-256-GCM (`VOF1`) if `vaultE2EE` mode, or computes raw SHA-256 if `directReadable`
/// 2. Streams 8 MiB chunks directly from iPhone -> Google Drive (or any `CloudStorageProvider`)
/// 3. Enforces the 3-Step Safety Gate: verifies cloud `sha256Checksum` + `size` + `isTrashed == false`
/// 4. Persists verified record in `LocalCatalogStore` + syncs encrypted manifest to Drive `appDataFolder`
/// 5. Triggers safe iPhone local deletion ONLY after all checks pass
/// 6. Restores & verifies any offloaded file back to the iPhone on demand
public final class OnDeviceOffloadEngine: Sendable {
    private let config: AppConfiguration
    private let provider: any CloudStorageProvider
    private let catalog: LocalCatalogStore
    private let keychain: KeychainManager
    private let crypto: VaultCryptoEngine

    public init(
        config: AppConfiguration,
        provider: any CloudStorageProvider,
        catalog: LocalCatalogStore,
        keychain: KeychainManager,
        crypto: VaultCryptoEngine = VaultCryptoEngine()
    ) {
        self.config = config
        self.provider = provider
        self.catalog = catalog
        self.keychain = keychain
        self.crypto = crypto
    }

    /// Executes a verified, zero-data-loss offload from iPhone -> Cloud Provider.
    public func offloadFile(
        localURL: URL,
        localAssetID: String,
        originalFilename: String,
        mediaType: String,
        encryptionMode: EncryptionMode,
        onProgress: (@Sendable (Double) -> Void)? = nil,
        onSafeToDeleteLocal: @Sendable () async throws -> Void
    ) async throws -> OffloadAssetRecord {
        let assetUUID = UUID()
        let uploadURL: URL
        let plainSize: Int64
        let uploadSize: Int64
        let plainSHA: String
        let uploadSHA: String
        var tempEncryptedURL: URL?

        if encryptionMode == .vaultE2EE {
            let masterKey = try keychain.getOrCreateMasterKey(requireBiometry: true)
            let tempDest = FileManager.default.temporaryDirectory
                .appendingPathComponent("\(assetUUID.uuidString).vof")
            let artifacts = try crypto.encryptFile(
                at: localURL,
                to: tempDest,
                fileUUID: assetUUID,
                masterKey: masterKey,
                chunkSizeBytes: config.uploadChunkSizeBytes
            )
            tempEncryptedURL = tempDest
            uploadURL = tempDest
            plainSize = artifacts.plaintextByteSize
            uploadSize = artifacts.ciphertextByteSize
            plainSHA = artifacts.plaintextSHA256Hex
            uploadSHA = artifacts.ciphertextSHA256Hex
        } else {
            let attrs = try FileManager.default.attributesOfItem(atPath: localURL.path)
            let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
            let digest = try crypto.sha256Hex(of: localURL)
            uploadURL = localURL
            plainSize = size
            uploadSize = size
            plainSHA = digest
            uploadSHA = digest
        }

        defer {
            if let tempEncryptedURL {
                try? FileManager.default.removeItem(at: tempEncryptedURL)
            }
        }

        var record = OffloadAssetRecord(
            id: assetUUID,
            localAssetID: localAssetID,
            originalFilename: originalFilename,
            mediaType: mediaType,
            encryptionMode: encryptionMode,
            providerID: provider.providerID,
            byteSize: plainSize,
            uploadedByteSize: uploadSize,
            plaintextSHA256: plainSHA,
            uploadedSHA256: uploadSHA,
            status: .uploading
        )
        try await catalog.upsert(record)

        // Direct iPhone -> Cloud resumable upload
        let cloudFileID = try await provider.uploadFileResumable(
            fileURL: uploadURL,
            totalBytes: uploadSize,
            encryptionMode: encryptionMode,
            assetUUID: assetUUID,
            plainFilename: encryptionMode == .directReadable ? originalFilename : nil,
            chunkSizeBytes: config.uploadChunkSizeBytes,
            onProgress: onProgress
        )

        // 3-Step Safety Gate: verify cloud SHA-256, byte length, and non-trashed state
        let receipt = try await provider.verifyObject(cloudFileID: cloudFileID)
        guard !receipt.isTrashed else {
            record.status = .failed
            try await catalog.upsert(record)
            throw OnDeviceOffloadError.cloudTrashed
        }

        guard receipt.sha256Checksum.lowercased() == uploadSHA.lowercased(),
              receipt.byteSize == uploadSize else {
            record.status = .failed
            try await catalog.upsert(record)
            throw OnDeviceOffloadError.integrityMismatch(
                expectedSHA: uploadSHA,
                actualSHA: receipt.sha256Checksum,
                expectedSize: uploadSize,
                actualSize: receipt.byteSize
            )
        }

        // Commit verified state BEFORE touching local iPhone copy
        record.cloudFileID = receipt.cloudFileID
        record.status = .verifiedInCloud
        record.verifiedAt = Date()
        try await catalog.upsert(record)
        try await backupEncryptedManifestToCloud()

        // Only now allow safe iPhone deletion (moves to Apple Recently Deleted 30-day safety net)
        guard record.status == .verifiedInCloud, record.verifiedAt != nil else {
            throw OnDeviceOffloadError.safetyGateViolation
        }
        try await onSafeToDeleteLocal()

        record.status = .offloaded
        record.offloadedAt = Date()
        try await catalog.upsert(record)
        try await backupEncryptedManifestToCloud()
        return record
    }

    /// Restores any offloaded asset from Google Drive back to a verified local file on the iPhone.
    public func restoreAsset(
        record: OffloadAssetRecord,
        to destinationURL: URL,
        onProgress: (@Sendable (Double) -> Void)? = nil
    ) async throws -> URL {
        guard let cloudFileID = record.cloudFileID else {
            throw OnDeviceOffloadError.missingCloudFileID
        }

        let tempDownload = FileManager.default.temporaryDirectory
            .appendingPathComponent("restore-\(record.id.uuidString).tmp")
        defer { try? FileManager.default.removeItem(at: tempDownload) }

        try await provider.downloadFile(
            cloudFileID: cloudFileID,
            to: tempDownload,
            onProgress: onProgress
        )

        let downloadedSHA = try crypto.sha256Hex(of: tempDownload)
        guard downloadedSHA.lowercased() == record.uploadedSHA256.lowercased() else {
            throw OnDeviceOffloadError.restoreChecksumMismatch
        }

        if record.encryptionMode == .vaultE2EE {
            let masterKey = try keychain.loadMasterKey()
            _ = try crypto.decryptFile(
                at: tempDownload,
                to: destinationURL,
                fileUUID: record.id,
                masterKey: masterKey,
                expectedPlaintextSHA256: record.plaintextSHA256
            )
        } else {
            try? FileManager.default.removeItem(at: destinationURL)
            try FileManager.default.copyItem(at: tempDownload, to: destinationURL)
        }
        return destinationURL
    }

    /// Encrypts the local catalog with the Vault Master Key and syncs it to Google Drive `appDataFolder`.
    public func backupEncryptedManifestToCloud() async throws {
        let masterKey = try keychain.getOrCreateMasterKey(requireBiometry: true)
        let plainJSON = try await catalog.exportJSONData()
        let sealed = try AES.GCM.seal(plainJSON, using: masterKey)
        if let combined = sealed.combined {
            try await provider.syncEncryptedManifest(combined)
        }
    }

    /// Recovers the full Vault catalog on a new iPhone after importing the `VOF1-...` Recovery Key.
    public func restoreCatalogFromCloud() async throws {
        guard let encrypted = try await provider.fetchEncryptedManifest() else { return }
        let masterKey = try keychain.loadMasterKey()
        let box = try AES.GCM.SealedBox(combined: encrypted)
        let plainJSON = try AES.GCM.open(box, using: masterKey)
        try await catalog.mergeFromJSONData(plainJSON)
    }
}
