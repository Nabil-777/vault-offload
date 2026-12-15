import Foundation

public enum OffloadRecordStatus: String, Codable, Sendable {
    case uploading = "UPLOADING"
    case verifiedInCloud = "VERIFIED_IN_CLOUD"
    case offloaded = "OFFLOADED"
    case failed = "FAILED"
}

/// Persistent on-device record of an offloaded iPhone photo, video, or document.
public struct OffloadAssetRecord: Identifiable, Codable, Sendable {
    public let id: UUID
    public let localAssetID: String
    public let originalFilename: String
    public let mediaType: String
    public let encryptionMode: EncryptionMode
    public let providerID: String
    public let byteSize: Int64
    public let uploadedByteSize: Int64
    public let plaintextSHA256: String
    public let uploadedSHA256: String
    public var cloudFileID: String?
    public var status: OffloadRecordStatus
    public var verifiedAt: Date?
    public var offloadedAt: Date?
    public let createdAt: Date

    public init(
        id: UUID,
        localAssetID: String,
        originalFilename: String,
        mediaType: String,
        encryptionMode: EncryptionMode,
        providerID: String,
        byteSize: Int64,
        uploadedByteSize: Int64,
        plaintextSHA256: String,
        uploadedSHA256: String,
        cloudFileID: String? = nil,
        status: OffloadRecordStatus = .uploading,
        verifiedAt: Date? = nil,
        offloadedAt: Date? = nil,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.localAssetID = localAssetID
        self.originalFilename = originalFilename
        self.mediaType = mediaType
        self.encryptionMode = encryptionMode
        self.providerID = providerID
        self.byteSize = byteSize
        self.uploadedByteSize = uploadedByteSize
        self.plaintextSHA256 = plaintextSHA256
        self.uploadedSHA256 = uploadedSHA256
        self.cloudFileID = cloudFileID
        self.status = status
        self.verifiedAt = verifiedAt
        self.offloadedAt = offloadedAt
        self.createdAt = createdAt
    }
}

/// Atomic on-device catalog persisted inside the iPhone sandbox with `NSFileProtectionComplete`.
/// Zero external database server required!
public actor LocalCatalogStore {
    private let fileURL: URL
    private var records: [UUID: OffloadAssetRecord] = [:]

    public init(directory: URL? = nil) {
        let base = directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        self.fileURL = base.appendingPathComponent("vaultoffload_catalog_v1.json")
        if let data = try? Data(contentsOf: fileURL),
           let decoded = try? JSONDecoder().decode([OffloadAssetRecord].self, from: data) {
            for item in decoded {
                records[item.id] = item
            }
        }
    }

    public func allRecords() -> [OffloadAssetRecord] {
        records.values.sorted { $0.createdAt > $1.createdAt }
    }

    public func record(id: UUID) -> OffloadAssetRecord? {
        records[id]
    }

    public func upsert(_ record: OffloadAssetRecord) throws {
        records[record.id] = record
        try persist()
    }

    public func exportJSONData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(allRecords())
    }

    public func mergeFromJSONData(_ data: Data) throws {
        let incoming = try JSONDecoder().decode([OffloadAssetRecord].self, from: data)
        for item in incoming where records[item.id] == nil {
            records[item.id] = item
        }
        try persist()
    }

    private func persist() throws {
        let data = try exportJSONData()
        try data.write(to: fileURL, options: [.atomic, .completeFileProtection])
    }
}
