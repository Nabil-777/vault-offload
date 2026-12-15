import Foundation

/// Deterministic binary envelope specification (`VOF1`) for `vault_e2ee` mode.
///
/// Key Hierarchy (Zero-Knowledge on iPhone):
/// 1. User Vault Master Key (256-bit) lives ONLY in iOS Keychain
///    (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + Biometric `SecAccessControl`).
///    Optional Recovery Kit (24-word mnemonic / encrypted recovery key) stays with the user.
/// 2. Per-file Data Encryption Key (DEK, 256-bit random) encrypts file chunks via AES-256-GCM.
/// 3. Per-chunk nonce = HKDF-SHA256(DEK, info="vof1-chunk-\(chunkIndex)") truncated to 96 bits,
///    preventing nonce reuse and chunk reordering attacks.
/// 4. Chunk index & file UUID are bound as AES-GCM Additional Authenticated Data (AAD).
public enum VaultCryptoSpec {
    /// 4-byte ASCII magic identifying a VaultOffload v1 encrypted blob.
    public static let magicHeader: [UInt8] = [0x56, 0x4F, 0x46, 0x31] // "VOF1"
    public static let formatVersion: UInt8 = 1

    public static let symmetricKeyBits: Int = 256
    public static let symmetricKeyBytes: Int = 32
    public static let nonceBytes: Int = 12
    public static let gcmTagBytes: Int = 16
    public static let saltBytes: Int = 32

    /// Plaintext chunk size aligned to Google Drive resumable upload granularity (8 MiB).
    public static let defaultPlaintextChunkBytes: Int = 8 * 1024 * 1024

    /// Keychain accessibility constants enforced for all VaultOffload secrets.
    public enum KeychainPolicy {
        public static let masterKeyAccount = "vault.master.key.v1"
        public static let sessionTokenAccount = "orchestrator.session.v1"
        public static let thisDeviceOnly = true
        public static let requireBiometryForMasterKey = true
    }
}
