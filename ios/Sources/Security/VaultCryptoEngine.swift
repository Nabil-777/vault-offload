import CryptoKit
import Foundation

public struct EncryptedFileArtifacts: Sendable {
    public let outputURL: URL
    public let plaintextByteSize: Int64
    public let ciphertextByteSize: Int64
    public let plaintextSHA256Hex: String
    public let ciphertextSHA256Hex: String
}

public struct DecryptedFileArtifacts: Sendable {
    public let outputURL: URL
    public let plaintextByteSize: Int64
    public let plaintextSHA256Hex: String
}

public enum VaultCryptoError: Error, LocalizedError {
    case invalidMagicHeader
    case unsupportedFormatVersion(UInt8)
    case truncatedHeader
    case truncatedChunk(UInt64)
    case checksumMismatch(expected: String, actual: String)

    public var errorDescription: String? {
        switch self {
        case .invalidMagicHeader:
            return "File does not start with the expected VOF1 encrypted vault magic header."
        case .unsupportedFormatVersion(let v):
            return "Unsupported VOF format version: \(v)."
        case .truncatedHeader:
            return "Encrypted vault header is incomplete or corrupted."
        case .truncatedChunk(let idx):
            return "Encrypted chunk #\(idx) is truncated or corrupted."
        case .checksumMismatch(let expected, let actual):
            return "SHA-256 verification failed (expected \(expected), got \(actual))."
        }
    }
}

/// Streaming `VOF1` AES-256-GCM file encryptor & decryptor.
///
/// Streams 8 MiB chunks directly between disk handles so 4K videos (multiple GB)
/// never exhaust iPhone memory, while computing both plaintext and ciphertext SHA-256
/// hashes in a single pass.
public struct VaultCryptoEngine: Sendable {
    private static let wrappedDEKCombinedBytes =
        VaultCryptoSpec.nonceBytes + VaultCryptoSpec.symmetricKeyBytes + VaultCryptoSpec.gcmTagBytes

    public init() {}

    /// Encrypts `sourceURL` -> `destinationURL` using a fresh random per-file DEK wrapped by `masterKey`.
    public func encryptFile(
        at sourceURL: URL,
        to destinationURL: URL,
        fileUUID: UUID,
        masterKey: SymmetricKey,
        chunkSizeBytes: Int = VaultCryptoSpec.defaultPlaintextChunkBytes
    ) throws -> EncryptedFileArtifacts {
        let reader = try FileHandle(forReadingFrom: sourceURL)
        defer { try? reader.close() }

        FileManager.default.createFile(atPath: destinationURL.path, contents: nil)
        let writer = try FileHandle(forWritingTo: destinationURL)
        defer { try? writer.close() }

        let fileDEK = SymmetricKey(size: .bits256)
        let salt = Data((0..<VaultCryptoSpec.saltBytes).map { _ in UInt8.random(in: 0...255) })
        let wrappedDEK = try wrapDEK(fileDEK, using: masterKey, fileUUID: fileUUID)

        var header = Data()
        header.append(contentsOf: VaultCryptoSpec.magicHeader)
        header.append(VaultCryptoSpec.formatVersion)
        header.append(UInt32(chunkSizeBytes).bigEndianData)
        header.append(salt)
        header.append(wrappedDEK)

        var plainHasher = SHA256()
        var cipherHasher = SHA256()
        var plainTotal: Int64 = 0
        var cipherTotal: Int64 = 0

        try writer.write(contentsOf: header)
        cipherHasher.update(data: header)
        cipherTotal += Int64(header.count)

        var chunkIndex: UInt64 = 0
        while true {
            guard let chunk = try reader.read(upToCount: chunkSizeBytes), !chunk.isEmpty else {
                break
            }
            plainHasher.update(data: chunk)
            plainTotal += Int64(chunk.count)

            let nonce = try deriveChunkNonce(dek: fileDEK, salt: salt, chunkIndex: chunkIndex)
            let aad = makeChunkAAD(fileUUID: fileUUID, chunkIndex: chunkIndex)
            let sealed = try AES.GCM.seal(chunk, using: fileDEK, nonce: nonce, authenticating: aad)

            var frame = Data()
            frame.append(UInt32(sealed.ciphertext.count).bigEndianData)
            frame.append(sealed.ciphertext)
            frame.append(sealed.tag)

            try writer.write(contentsOf: frame)
            cipherHasher.update(data: frame)
            cipherTotal += Int64(frame.count)
            chunkIndex += 1
        }

        return EncryptedFileArtifacts(
            outputURL: destinationURL,
            plaintextByteSize: plainTotal,
            ciphertextByteSize: cipherTotal,
            plaintextSHA256Hex: plainHasher.finalize().hexString,
            ciphertextSHA256Hex: cipherHasher.finalize().hexString
        )
    }

    /// Streams and decrypts a `VOF1` encrypted file back to plaintext and verifies SHA-256.
    public func decryptFile(
        at encryptedURL: URL,
        to destinationURL: URL,
        fileUUID: UUID,
        masterKey: SymmetricKey,
        expectedPlaintextSHA256: String? = nil
    ) throws -> DecryptedFileArtifacts {
        let reader = try FileHandle(forReadingFrom: encryptedURL)
        defer { try? reader.close() }

        FileManager.default.createFile(atPath: destinationURL.path, contents: nil)
        let writer = try FileHandle(forWritingTo: destinationURL)
        defer { try? writer.close() }

        let headerSize = 4 + 1 + 4 + VaultCryptoSpec.saltBytes + Self.wrappedDEKCombinedBytes
        guard let header = try reader.read(upToCount: headerSize), header.count == headerSize else {
            throw VaultCryptoError.truncatedHeader
        }

        guard Array(header.prefix(4)) == VaultCryptoSpec.magicHeader else {
            throw VaultCryptoError.invalidMagicHeader
        }
        let version = header[4]
        guard version == VaultCryptoSpec.formatVersion else {
            throw VaultCryptoError.unsupportedFormatVersion(version)
        }

        let saltStart = 9
        let saltEnd = saltStart + VaultCryptoSpec.saltBytes
        let salt = header.subdata(in: saltStart..<saltEnd)
        let wrappedDEK = header.subdata(in: saltEnd..<headerSize)
        let fileDEK = try unwrapDEK(wrappedDEK, using: masterKey, fileUUID: fileUUID)

        var plainHasher = SHA256()
        var plainTotal: Int64 = 0
        var chunkIndex: UInt64 = 0

        while true {
            guard let lenBytes = try reader.read(upToCount: 4), !lenBytes.isEmpty else {
                break
            }
            guard lenBytes.count == 4 else {
                throw VaultCryptoError.truncatedChunk(chunkIndex)
            }
            let cipherLen = Int(UInt32(bigEndianData: lenBytes))
            guard let body = try reader.read(upToCount: cipherLen + VaultCryptoSpec.gcmTagBytes),
                  body.count == cipherLen + VaultCryptoSpec.gcmTagBytes else {
                throw VaultCryptoError.truncatedChunk(chunkIndex)
            }

            let ciphertext = body.prefix(cipherLen)
            let tag = body.suffix(VaultCryptoSpec.gcmTagBytes)
            let nonce = try deriveChunkNonce(dek: fileDEK, salt: salt, chunkIndex: chunkIndex)
            let aad = makeChunkAAD(fileUUID: fileUUID, chunkIndex: chunkIndex)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            let plaintext = try AES.GCM.open(box, using: fileDEK, authenticating: aad)

            try writer.write(contentsOf: plaintext)
            plainHasher.update(data: plaintext)
            plainTotal += Int64(plaintext.count)
            chunkIndex += 1
        }

        let actualHex = plainHasher.finalize().hexString
        if let expected = expectedPlaintextSHA256?.lowercased(), actualHex != expected {
            try? FileManager.default.removeItem(at: destinationURL)
            throw VaultCryptoError.checksumMismatch(expected: expected, actual: actualHex)
        }

        return DecryptedFileArtifacts(
            outputURL: destinationURL,
            plaintextByteSize: plainTotal,
            plaintextSHA256Hex: actualHex
        )
    }

    /// Computes streaming SHA-256 of any file on disk (used for `direct_readable` & restore checks).
    public func sha256Hex(of fileURL: URL, bufferSize: Int = 1_048_576) throws -> String {
        let reader = try FileHandle(forReadingFrom: fileURL)
        defer { try? reader.close() }
        var hasher = SHA256()
        while let data = try reader.read(upToCount: bufferSize), !data.isEmpty {
            hasher.update(data: data)
        }
        return hasher.finalize().hexString
    }

    private func wrapDEK(_ dek: SymmetricKey, using masterKey: SymmetricKey, fileUUID: UUID) throws -> Data {
        let rawDEK = dek.withUnsafeBytes { Data($0) }
        let aad = Data("vof1-dek-\(fileUUID.uuidString)".utf8)
        let sealed = try AES.GCM.seal(rawDEK, using: masterKey, authenticating: aad)
        return sealed.combined!
    }

    private func unwrapDEK(_ combined: Data, using masterKey: SymmetricKey, fileUUID: UUID) throws -> SymmetricKey {
        let aad = Data("vof1-dek-\(fileUUID.uuidString)".utf8)
        let box = try AES.GCM.SealedBox(combined: combined)
        let rawDEK = try AES.GCM.open(box, using: masterKey, authenticating: aad)
        return SymmetricKey(data: rawDEK)
    }

    private func deriveChunkNonce(
        dek: SymmetricKey,
        salt: Data,
        chunkIndex: UInt64
    ) throws -> AES.GCM.Nonce {
        let info = Data("vof1-chunk-\(chunkIndex)".utf8)
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: dek,
            salt: salt,
            info: info,
            outputByteCount: VaultCryptoSpec.nonceBytes
        )
        let nonceData = derived.withUnsafeBytes { Data($0) }
        return try AES.GCM.Nonce(data: nonceData)
    }

    private func makeChunkAAD(fileUUID: UUID, chunkIndex: UInt64) -> Data {
        var aad = Data("vof1|\(fileUUID.uuidString)|".utf8)
        aad.append(chunkIndex.bigEndianData)
        return aad
    }
}

private extension UInt32 {
    var bigEndianData: Data {
        var val = self.bigEndian
        return Data(bytes: &val, count: MemoryLayout<UInt32>.size)
    }

    init(bigEndianData data: Data) {
        self = data.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
    }
}

private extension UInt64 {
    var bigEndianData: Data {
        var val = self.bigEndian
        return Data(bytes: &val, count: MemoryLayout<UInt64>.size)
    }
}

private extension SHA256.Digest {
    var hexString: String {
        self.map { String(format: "%02x", $0) }.joined()
    }
}
