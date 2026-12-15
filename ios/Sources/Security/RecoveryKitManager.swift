import CryptoKit
import Foundation

public enum RecoveryKitError: Error, LocalizedError {
    case invalidPrefix
    case invalidCharacter(Character)
    case invalidLength
    case checksumMismatch

    public var errorDescription: String? {
        switch self {
        case .invalidPrefix:
            return "Recovery key must start with 'VOF1-'."
        case .invalidCharacter(let ch):
            return "Recovery key contains an unrecognized character: '\(ch)'."
        case .invalidLength:
            return "Recovery key length is invalid; check for missing groups."
        case .checksumMismatch:
            return "Recovery key checksum failed — verify every character carefully."
        }
    }
}

/// Encodes and restores the 256-bit Vault Master Key using a Crockford Base32
/// checksummed Recovery Key (`VOF1-XXXXX-XXXXX-...`).
///
/// Zero-Knowledge Guarantee:
/// The Recovery Key is generated 100% offline on the iPhone and NEVER sent to the
/// Backend Orchestrator or Google Drive. Store it offline or in a password manager
/// so you can decrypt your Google Drive Vault from a new iPhone if your device is lost.
public struct RecoveryKitManager: Sendable {
    // Crockford Base32 alphabet (excludes ambiguous I, L, O, U)
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    private static let reverseMap: [Character: UInt8] = {
        var map: [Character: UInt8] = [:]
        for (idx, ch) in alphabet.enumerated() {
            map[ch] = UInt8(idx)
        }
        // Tolerate common human transcription look-alikes
        map["O"] = 0
        map["I"] = 1
        map["L"] = 1
        return map
    }()

    public init() {}

    /// Exports a 256-bit Vault Master Key into a checksummed `VOF1-...` Recovery Key string.
    public func exportRecoveryKey(from masterKey: SymmetricKey) -> String {
        let rawKey = masterKey.withUnsafeBytes { Data($0) }
        let checksum = Data(SHA256.hash(data: rawKey).prefix(2))
        let payload = rawKey + checksum // 34 bytes = 272 bits -> 55 Base32 chars (11 groups of 5)
        let encoded = encodeBase32(payload)
        let groups = stride(from: 0, to: encoded.count, by: 5).map { start -> String in
            let s = encoded.index(encoded.startIndex, offsetBy: start)
            let e = encoded.index(s, offsetBy: min(5, encoded.count - start))
            return String(encoded[s..<e])
        }
        return "VOF1-" + groups.joined(separator: "-")
    }

    /// Validates checksum and reconstructs the exact 256-bit `SymmetricKey` on a new iPhone.
    public func importRecoveryKey(_ formatted: String) throws -> SymmetricKey {
        let normalized = formatted
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .uppercased()

        guard normalized.hasPrefix("VOF1-") else {
            throw RecoveryKitError.invalidPrefix
        }

        let body = normalized
            .dropFirst(5)
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: " ", with: "")

        let decoded = try decodeBase32(body)
        guard decoded.count == VaultCryptoSpec.symmetricKeyBytes + 2 else {
            throw RecoveryKitError.invalidLength
        }

        let rawKey = decoded.prefix(VaultCryptoSpec.symmetricKeyBytes)
        let providedChecksum = decoded.suffix(2)
        let expectedChecksum = Data(SHA256.hash(data: rawKey).prefix(2))

        guard providedChecksum == expectedChecksum else {
            throw RecoveryKitError.checksumMismatch
        }
        return SymmetricKey(data: rawKey)
    }

    /// Restores the Vault Master Key directly into the iOS Keychain protected by Face ID.
    public func restoreIntoKeychain(
        recoveryKey: String,
        keychain: KeychainManager,
        requireBiometry: Bool = true
    ) throws {
        let key = try importRecoveryKey(recoveryKey)
        try keychain.saveMasterKey(key, requireBiometry: requireBiometry)
    }

    // MARK: - Crockford Base32 Helpers

    private func encodeBase32(_ data: Data) -> String {
        var result = ""
        var buffer: UInt32 = 0
        var bitsLeft = 0

        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bitsLeft += 8
            while bitsLeft >= 5 {
                bitsLeft -= 5
                let index = Int((buffer >> bitsLeft) & 0x1F)
                result.append(Self.alphabet[index])
            }
        }
        if bitsLeft > 0 {
            let index = Int((buffer << (5 - bitsLeft)) & 0x1F)
            result.append(Self.alphabet[index])
        }
        return result
    }

    private func decodeBase32(_ text: String) throws -> Data {
        var bytes = Data()
        var buffer: UInt32 = 0
        var bitsLeft = 0

        for ch in text {
            guard let val = Self.reverseMap[ch] else {
                throw RecoveryKitError.invalidCharacter(ch)
            }
            buffer = (buffer << 5) | UInt32(val)
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                bytes.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }
        return bytes
    }
}
