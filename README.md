# VaultOffload — Zero-Server Native iOS Storage Offload & Hybrid E2EE Vault

[![Build iOS IPA](https://github.com/Nabil-777/vault-offload/actions/workflows/build-ios-ipa.yml/badge.svg)](https://github.com/Nabil-777/vault-offload/actions/workflows/build-ios-ipa.yml)
[![Swift](https://img.shields.io/badge/Swift-6%20%2F%20SwiftUI-F05138?logo=swift&logoColor=white)](https://www.swift.org/)
[![CryptoKit](https://img.shields.io/badge/Crypto-AES--256--GCM%20%2B%20HKDF--SHA256-00BABC)](https://developer.apple.com/documentation/cryptokit)
[![OAuth2 PKCE](https://img.shields.io/badge/Auth-OAuth2%20PKCE%20(Least--Privilege)-4285F4?logo=google&logoColor=white)](https://oauth.net/2/pkce/)
[![License: MIT](https://img.shields.io/badge/License-MIT-00BABC.svg)](LICENSE)

A **100% standalone, zero-server native iOS application** engineered in **Swift 6 / SwiftUI** and **Apple CryptoKit** for offloading photos and multi-gigabyte 4K videos directly from iPhone to cloud storage with **client-side streaming AES-256-GCM encryption**, biometric Keychain protection, offline checksummed Recovery Kits, and a strict **3-step zero-data-loss verification gate**.

---

## Architecture & 3-Step Safety Gate

```mermaid
flowchart LR
    Photos["iOS Photo Library\n(PhotoLibraryScanner)"] --> Engine["OnDeviceOffloadEngine\n(Policy & Resumable Pipeline)"]
    Engine --> Mode{"Per-File Policy\n(JSON Schema)"}
    Mode -->|"vault_e2ee"| Crypto["VaultCryptoEngine (VOF1)\n8 MiB Streaming AES-256-GCM\n+ HKDF-SHA256 Nonces"]
    Mode -->|"direct_readable"| Direct["Direct TLS Upload\n+ Single-Pass SHA-256"]
    Keychain["iOS Keychain\n(Biometric Master Key)"] -.->|"Unwrap / Wrap DEK"| Crypto
    Crypto & Direct --> Cloud["CloudStorageProvider Protocol\n(GoogleDriveProvider · OAuth2 PKCE)"]
    Cloud --> Gate["3-Step Safety Gate\n1. Resumable Upload Complete\n2. Remote SHA-256 & Size Match\n3. Encrypted Catalog Synced"]
    Gate --> Delete["iOS Confirmation Sheet\n(Move to Recently Deleted)"]
```

---

## Cryptographic Design (`VOF1` Binary Envelope)

All cryptographic primitives are implemented natively on-device (`ios/Sources/Security/CryptoSpec.swift` & `VaultCryptoEngine.swift`) with **zero backend servers** and **zero key escrow**:

| Layer | Specification | Security Property |
| :--- | :--- | :--- |
| **Vault Master Key** | 256-bit key in iOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + Biometric `SecAccessControl`) | Never leaves the device; protected by Face ID / Touch ID |
| **Per-File DEK** | Fresh random 256-bit Data Encryption Key per file | Compromise of one file's DEK cannot decrypt any other file |
| **Cipher & Streaming** | **AES-256-GCM** over **8 MiB** disk-to-disk chunks | Multi-GB 4K videos encrypt/decrypt in constant memory while hashing plaintext & ciphertext SHA-256 in a single pass |
| **Per-Chunk Nonce** | `HKDF-SHA256(DEK, info="vof1-chunk-\(chunkIndex)")` truncated to 96 bits | Deterministic non-reusable nonces; eliminates chunk-reordering attacks |
| **Authenticated Data (AAD)** | Chunk index + file UUID bound to every AES-GCM tag | Detects truncation, tampering, or cross-file chunk substitution |
| **Disaster Recovery** | Offline checksummed `VOF1-...` Recovery Kit + encrypted manifest in Drive `appDataFolder` | Full restore on a new iPhone with zero server dependency |

---

## Key Engineering Features

- **Zero-Server On-Device Execution:** Eliminates hosting costs and third-party server attack surface — the iPhone communicates directly with cloud storage over TLS.
- **Least-Privilege OAuth2 PKCE:** Uses only `drive.file` and `drive.appdata` scopes (cannot read or list unrelated files in the user's Google Drive).
- **Extensible Cloud Abstraction:** Clean `CloudStorageProvider` Swift protocol with a full `GoogleDriveProvider` implementation, ready for S3, Backblaze B2, or OneDrive adapters.
- **Declarative Offload Policies:** JSON Schema-validated YAML policies (`config/offload-policy.schema.json`, `config/policies/default.yaml`) controlling encryption modes, chunk sizes, and retention rules.
- **Automated Free macOS CI (`.ipa` Build):** GitHub Actions workflow (`macos-15` + XcodeGen) compiles, verifies `Info.plist` URL schemes, and packages an unsigned `.ipa` artifact automatically on every push.

---

## Project Structure

```text
.
├── .github/workflows/
│   └── build-ios-ipa.yml           # Free macOS CI generating unsigned .ipa via XcodeGen
├── config/
│   ├── offload-policy.schema.json  # JSON Schema for offload rules
│   ├── policies/default.yaml       # Default hybrid encryption & safety-gate policy
│   └── providers/google-drive.yaml # Provider capabilities & chunk alignment config
├── docs/
│   └── CONFIG_GUIDE.md             # Google OAuth PKCE setup & free iPhone sideloading guide
└── ios/
    ├── project.yml                 # XcodeGen project specification
    ├── Config/                     # Base/Dev/Staging/Release xcconfig & Secrets.xcconfig.example
    └── Sources/
        ├── App/                    # SwiftUI app entry point
        ├── Cloud/                  # CloudStorageProvider, GoogleDriveProvider, GoogleOAuthManager
        ├── Config/                 # Environment & policy configuration loader
        ├── Security/               # CryptoSpec, VaultCryptoEngine, KeychainManager, RecoveryKitManager
        ├── Storage/                # PhotoLibraryScanner & NSFileProtectionComplete LocalCatalogStore
        ├── Transfer/               # OnDeviceOffloadEngine (resumable upload + 3-step safety gate)
        └── UI/                     # StorageDashboardView, CloudVaultBrowserView, RecoveryKitSheetView
```

---

## Build & Setup

See **[docs/CONFIG_GUIDE.md](docs/CONFIG_GUIDE.md)** for the full step-by-step setup (Google Cloud OAuth2 iOS Client, `Secrets.xcconfig`, XcodeGen project generation, and GitHub Actions `.ipa` build).

```bash
# 1. Copy secrets template (gitignored)
cp ios/Config/Secrets.xcconfig.example ios/Config/Secrets.xcconfig

# 2. Generate Xcode project from spec (macOS)
cd ios && xcodegen generate

# 3. Open VaultOffload.xcodeproj in Xcode and build for iOS
```

---

## License

MIT © [Nabil Baghoughi](https://github.com/Nabil-777)
