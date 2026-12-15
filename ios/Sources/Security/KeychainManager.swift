import CryptoKit
import Foundation
import Security

public enum KeychainError: Error, LocalizedError {
    case accessControlCreationFailed(CFError?)
    case unexpectedStatus(OSStatus)
    case itemNotFound
    case invalidKeyLength

    public var errorDescription: String? {
        switch self {
        case .accessControlCreationFailed(let err):
            return "Failed to configure biometric Keychain access control: \(String(describing: err))."
        case .unexpectedStatus(let status):
            return "iOS Keychain operation failed with OSStatus \(status)."
        case .itemNotFound:
            return "Vault Master Key not found in Keychain."
        case .invalidKeyLength:
            return "Stored Vault Master Key has an unexpected byte length."
        }
    }
}

/// Manages the 256-bit Vault Master Key inside the iOS Keychain.
///
/// Security guarantees:
/// - `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`: key is NEVER synced to iCloud Keychain
///   or included in unencrypted backups.
/// - `SecAccessControl` with `.biometryCurrentSet`: requires Face ID / Touch ID to unlock.
public final class KeychainManager: Sendable {
    private let serviceName: String

    public init(serviceName: String) {
        self.serviceName = serviceName
    }

    /// Generates and stores a fresh 256-bit Vault Master Key if one does not already exist.
    @discardableResult
    public func getOrCreateMasterKey(requireBiometry: Bool = true) throws -> SymmetricKey {
        do {
            return try loadMasterKey()
        } catch KeychainError.itemNotFound {
            let newKey = SymmetricKey(size: .bits256)
            try saveMasterKey(newKey, requireBiometry: requireBiometry)
            return newKey
        }
    }

    public func saveMasterKey(_ key: SymmetricKey, requireBiometry: Bool = true) throws {
        let keyData = key.withUnsafeBytes { Data($0) }

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: VaultCryptoSpec.KeychainPolicy.masterKeyAccount,
            kSecValueData as String: keyData,
        ]

        if requireBiometry {
            var accessError: Unmanaged<CFError>?
            guard let accessControl = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                .biometryCurrentSet,
                &accessError
            ) else {
                throw KeychainError.accessControlCreationFailed(accessError?.takeRetainedValue())
            }
            query[kSecAttrAccessControl as String] = accessControl
        } else {
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }

        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: VaultCryptoSpec.KeychainPolicy.masterKeyAccount,
        ] as CFDictionary)

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    public func loadMasterKey() throws -> SymmetricKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: VaultCryptoSpec.KeychainPolicy.masterKeyAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            throw KeychainError.itemNotFound
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainError.unexpectedStatus(status)
        }
        guard data.count == VaultCryptoSpec.symmetricKeyBytes else {
            throw KeychainError.invalidKeyLength
        }
        return SymmetricKey(data: data)
    }
}
