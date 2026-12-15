import Foundation

/// Verification receipt returned directly by the cloud provider after upload finishes.
public struct CloudObjectReceipt: Sendable, Codable {
    public let providerID: String
    public let cloudFileID: String
    public let sha256Checksum: String
    public let byteSize: Int64
    public let isTrashed: Bool
}

/// Pluggable on-device cloud storage port (OCP + DIP inside the iPhone app).
/// Add Backblaze B2, Cloudflare R2, S3, or OneDrive by implementing this protocol.
public protocol CloudStorageProvider: Sendable {
    var providerID: String { get }
    var displayName: String { get }

    func isConnected() -> Bool

    func uploadFileResumable(
        fileURL: URL,
        totalBytes: Int64,
        encryptionMode: EncryptionMode,
        assetUUID: UUID,
        plainFilename: String?,
        chunkSizeBytes: Int,
        onProgress: (@Sendable (Double) -> Void)?
    ) async throws -> String // Returns cloudFileID

    func verifyObject(cloudFileID: String) async throws -> CloudObjectReceipt

    func downloadFile(
        cloudFileID: String,
        to destinationURL: URL,
        onProgress: (@Sendable (Double) -> Void)?
    ) async throws

    /// Syncs the encrypted VaultOffload catalog manifest to provider app-data storage
    /// so a new iPhone can recover the full asset index with the Recovery Key.
    func syncEncryptedManifest(_ encryptedData: Data) async throws
    func fetchEncryptedManifest() async throws -> Data?
}
