import Foundation

/// Runtime environment injected via Xcode `.xcconfig` -> `Info.plist`.
public enum AppEnvironment: String, Sendable, Codable {
    case development
    case staging
    case production
}

/// Hybrid encryption mode selectable globally or per folder/album.
public enum EncryptionMode: String, Sendable, Codable, CaseIterable {
    /// Client-side AES-256-GCM before upload. Google Drive only sees encrypted `.vof` blobs.
    case vaultE2EE = "vault_e2ee"
    /// TLS 1.3 + OAuth2 transfer. Files remain directly viewable inside Google Drive.
    case directReadable = "direct_readable"
}

/// Strategy used after a file passes the 3-step cloud verification gate.
public enum LocalDeleteStrategy: String, Sendable, Codable {
    case confirmEachBatch = "confirm_each_batch"
    case iosRecentlyDeleted = "ios_recently_deleted"
    case keepLocalUntilManualPurge = "keep_local_until_manual_purge"
}

public enum ConfigurationError: Error, LocalizedError {
    case missingConfigDictionary
    case missingRequiredKey(String)
    case invalidChunkAlignment(Int)

    public var errorDescription: String? {
        switch self {
        case .missingConfigDictionary:
            return "VaultOffloadConfig dictionary is missing from Info.plist."
        case .missingRequiredKey(let key):
            return "Required configuration key '\(key)' is missing or empty."
        case .invalidChunkAlignment(let bytes):
            return "UploadChunkSizeBytes (\(bytes)) must be a positive multiple of 256 KiB (262144)."
        }
    }
}

/// Strongly-typed, fail-fast configuration loaded at iOS app launch.
/// 100% Standalone On-Device Architecture — zero external server required.
public struct AppConfiguration: Sendable {
    public static let googleDriveChunkGranularity = 262_144 // 256 KiB

    public let environment: AppEnvironment
    public let googleIOSClientID: String
    public let keychainServiceName: String
    public let defaultEncryptionMode: EncryptionMode
    public let uploadChunkSizeBytes: Int
    public let backgroundOffloadTaskID: String
    public let backgroundRestoreTaskID: String

    /// Non-negotiable data-loss prevention invariants (cannot be weakened by config).
    public struct SafetyGateInvariants: Sendable {
        public let requireSHA256Verification: Bool = true
        public let requireCloudMetadataCommit: Bool = true
        public let requireLocalCatalogCommit: Bool = true
        public let verifySHA256OnRestore: Bool = true
    }

    public let safetyGate = SafetyGateInvariants()

    public static func load(from bundle: Bundle = .main) throws -> AppConfiguration {
        guard let dict = bundle.object(forInfoDictionaryKey: "VaultOffloadConfig") as? [String: Any] else {
            throw ConfigurationError.missingConfigDictionary
        }

        func requireString(_ key: String) throws -> String {
            guard let raw = dict[key] as? String, !raw.trimmingCharacters(in: .whitespaces).isEmpty else {
                throw ConfigurationError.missingRequiredKey(key)
            }
            return raw
        }

        let envRaw = try requireString("Environment")
        let environment = AppEnvironment(rawValue: envRaw) ?? .production

        let chunkRaw = try requireString("UploadChunkSizeBytes")
        guard let chunkBytes = Int(chunkRaw),
              chunkBytes >= googleDriveChunkGranularity,
              chunkBytes % googleDriveChunkGranularity == 0 else {
            throw ConfigurationError.invalidChunkAlignment(Int(chunkRaw) ?? -1)
        }

        let modeRaw = try requireString("DefaultEncryptionMode")
        let defaultMode = EncryptionMode(rawValue: modeRaw) ?? .vaultE2EE

        return AppConfiguration(
            environment: environment,
            googleIOSClientID: try requireString("GoogleIOSClientID"),
            keychainServiceName: try requireString("KeychainServiceName"),
            defaultEncryptionMode: defaultMode,
            uploadChunkSizeBytes: chunkBytes,
            backgroundOffloadTaskID: try requireString("BackgroundOffloadTaskID"),
            backgroundRestoreTaskID: try requireString("BackgroundRestoreTaskID")
        )
    }
}
