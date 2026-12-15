# VaultOffload — 100% Standalone Native iPhone App ($0 Forever)

Secure iPhone storage offloading & cloud restore app — **everything runs natively inside your iPhone** with **zero external server** and **$0 hosting cost**:
- **Architecture**: 100% On-Device Swift 6 / SwiftUI (`OnDeviceOffloadEngine` + `LocalCatalogStore` + `VaultCryptoEngine` + `GoogleDriveProvider`)
- **Encryption**: Hybrid per-file/folder (`vault_e2ee` Client-Side `AES-256-GCM` + Face ID Keychain **or** `direct_readable` TLS + OAuth2)
- **Cloud Storage**: Direct **iPhone ↔ Google Drive (15 GB Free)** via least-privilege `drive.file` + `drive.appdata` OAuth2 PKCE (`CloudStorageProvider` protocol ready for S3 / Backblaze B2 / OneDrive)
- **Recovery**: Offline checksummed `VOF1-...` Recovery Key + encrypted manifest sync in Google Drive's hidden `appDataFolder`

---

## 1. 3-Step Safety Gate (Zero Data Loss on iPhone)

Before freeing space on your iPhone, every photo/video **must** pass all 3 on-device checks:
1. **Resumable Upload Complete** (`8 MiB` chunks aligned to Google Drive's mandatory `256 KiB` multiple)
2. **SHA-256 Integrity Verification** against Google Drive's `sha256Checksum`, `size`, and `trashed == false`
3. **Encrypted Catalog Committed** locally (`NSFileProtectionComplete`) + backed up to Drive `appDataFolder`

Only then does iOS present Apple's confirmation sheet to delete the local copy (moving it to iOS **Recently Deleted** as a 30-day safety net).

---

## 2. Step 1 — Free Google Cloud Console Setup (New "Google Auth Platform" UI)

1. Go to [Google Cloud Console](https://console.cloud.google.com/) -> select/create project **`VaultOffload`**.
2. **APIs & Services -> Library** -> search **Google Drive API** -> click **Enable**.
3. Open the left menu -> **Google Auth Platform** (replaces the old "OAuth Consent Screen"):
   - **Overview** -> click **Get Started**:
     - App name: `VaultOffload`, User support email: your Gmail.
     - Audience: choose **External** (or **Personal** if shown).
     - Contact email: your Gmail -> **Create**.
   - **Audience** tab -> under **Test users**, click **+ Add users** -> add your Gmail -> **Save**.
   - **Data Access** tab -> click **Add or remove scopes** -> search and check **only**:
     - `https://www.googleapis.com/auth/drive.file`
     - `https://www.googleapis.com/auth/drive.appdata`
     -> click **Update** -> **Save**.
   - **Clients** tab -> click **+ Create client**:
     - Application type: **iOS**
     - Name: `VaultOffload iOS`
     - Bundle ID: `com.vaultoffload.app` (use `com.vaultoffload.app.dev` if building Debug)
     -> click **Create**.
4. Copy the generated **Client ID** (e.g. `123456-abc.apps.googleusercontent.com`) and its prefix before `.apps.googleusercontent.com` (`123456-abc`).
   - *Note*: iOS PKCE requires **no client secret**!

---

## 3. Step 2 — Build & Install `.ipa` on Your iPhone for $0

### Option A — From Linux (No Mac Needed — Free GitHub Actions!)
1. Push this repo to GitHub.
2. Add two **Repository Secrets** in GitHub (`Settings -> Secrets and variables -> Actions`):
   - `GOOGLE_IOS_CLIENT_ID` = `123456-abc.apps.googleusercontent.com`
   - `GOOGLE_REVERSED_CLIENT_ID` = `123456-abc`
3. Run the workflow **Build Standalone iPhone App (.ipa)** in the GitHub **Actions** tab (uses GitHub's free `macos-15` runner).
4. Download **`VaultOffload-iPhone.ipa`** from the workflow Artifacts.
5. Install it onto your iPhone for **$0** using **SideStore**, **AltStore**, or **Sideloadly** (with your free Apple ID).

### Option B — If You Have a Mac (Xcode)
```bash
cd ios
cp Config/Secrets.xcconfig.example Config/Secrets.xcconfig
# Fill GOOGLE_IOS_CLIENT_ID, GOOGLE_REVERSED_CLIENT_ID, and DEVELOPMENT_TEAM
brew install xcodegen
xcodegen generate
open VaultOffload.xcodeproj
```
Select your iPhone via USB and press **Run (`Cmd + R`)** with your free Personal Team Apple ID.
