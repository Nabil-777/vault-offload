#if canImport(Photos)
import Foundation
import Photos

public struct OffloadCandidate: Identifiable, Sendable {
    public let id: String // PHAsset.localIdentifier
    public let mediaType: String
    public let byteSize: Int64
    public let createdAt: Date?
    public let originalFilename: String
}

public enum PhotoLibraryError: Error, LocalizedError {
    case assetNotFound
    case noPrimaryResource

    public var errorDescription: String? {
        switch self {
        case .assetNotFound:
            return "Selected photo or video could not be found in iPhone Photo Library."
        case .noPrimaryResource:
            return "Could not access original media data for this asset."
        }
    }
}

/// Scans iPhone PhotoKit for heavy storage consumers, exports originals for offload,
/// safely deletes verified local copies, and restores cloud files back to Camera Roll.
public final class PhotoLibraryScanner: Sendable {
    public init() {}

    /// Finds photos/videos exceeding `minFileSizeMB` and older than `olderThanDays`,
    /// sorted largest-first so the user reclaims maximum GB immediately.
    public func scanHeavyAssets(
        minFileSizeMB: Int = 25,
        olderThanDays: Int = 30
    ) async -> [OffloadCandidate] {
        let status = await PHPhotoLibrary.requestAuthorization(for: .readWrite)
        guard status == .authorized || status == .limited else { return [] }

        let cutoffDate = Calendar.current.date(byAdding: .day, value: -olderThanDays, to: Date())
        let minBytes = Int64(minFileSizeMB) * 1024 * 1024

        let options = PHFetchOptions()
        options.sortDescriptors = [NSSortDescriptor(key: "creationDate", ascending: true)]
        let fetched = PHAsset.fetchAssets(with: options)

        var candidates: [OffloadCandidate] = []
        fetched.enumerateObjects { asset, _, _ in
            if let cutoffDate, let created = asset.creationDate, created > cutoffDate {
                return
            }
            let resources = PHAssetResource.assetResources(for: asset)
            guard let primary = resources.first else { return }
            let size = (primary.value(forKey: "fileSize") as? CLong).map(Int64.init) ?? 0
            guard size >= minBytes else { return }

            candidates.append(
                OffloadCandidate(
                    id: asset.localIdentifier,
                    mediaType: asset.mediaType == .video ? "video" : "photo",
                    byteSize: size,
                    createdAt: asset.creationDate,
                    originalFilename: primary.originalFilename
                )
            )
        }
        return candidates.sorted { $0.byteSize > $1.byteSize }
    }

    /// Exports the original full-resolution asset file to a temporary URL for streaming upload.
    public func exportOriginalAsset(localIdentifier: String) async throws -> URL {
        let fetched = PHAsset.fetchAssets(withLocalIdentifiers: [localIdentifier], options: nil)
        guard let asset = fetched.firstObject else {
            throw PhotoLibraryError.assetNotFound
        }
        let resources = PHAssetResource.assetResources(for: asset)
        guard let primary = resources.first else {
            throw PhotoLibraryError.noPrimaryResource
        }

        let destURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("export-\(UUID().uuidString)-\(primary.originalFilename)")
        try? FileManager.default.removeItem(at: destURL)

        let options = PHAssetResourceRequestOptions()
        options.isNetworkAccessAllowed = true

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            PHAssetResourceManager.default().writeData(for: primary, toFile: destURL, options: options) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
        return destURL
    }

    /// Deletes ONLY verified assets from iPhone Photo Library (triggers iOS native confirmation sheet
    /// and moves items to iOS "Recently Deleted" for a 30-day safety net).
    public func deleteVerifiedLocalAssets(localIdentifiers: [String]) async throws {
        let fetched = PHAsset.fetchAssets(withLocalIdentifiers: localIdentifiers, options: nil)
        try await PHPhotoLibrary.shared().performChanges {
            PHAssetChangeRequest.deleteAssets(fetched)
        }
    }

    /// Restores a downloaded & verified photo or video back into the iPhone Camera Roll.
    public func restoreFileToPhotoLibrary(fileURL: URL, isVideo: Bool) async throws {
        try await PHPhotoLibrary.shared().performChanges {
            let request = PHAssetCreationRequest.forAsset()
            request.addResource(
                with: isVideo ? .video : .photo,
                fileURL: fileURL,
                options: nil
            )
        }
    }
}
#endif
