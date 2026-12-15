import Foundation

public enum GoogleDriveError: Error, LocalizedError {
    case httpError(Int, String)
    case missingUploadLocation
    case missingFileID
    case missingIntegrityMetadata

    public var errorDescription: String? {
        switch self {
        case .httpError(let code, let detail):
            return "Google Drive API failed (HTTP \(code)): \(detail)"
        case .missingUploadLocation:
            return "Google Drive did not return a resumable upload Location header."
        case .missingFileID:
            return "Google Drive upload finished without returning a file ID."
        case .missingIntegrityMetadata:
            return "Google Drive metadata is missing sha256Checksum or size."
        }
    }
}

/// Direct On-Device Google Drive v3 Cloud Provider (Zero Backend Server!).
///
/// Talks directly from the iPhone to Google Drive v3 APIs:
/// - Resumable 8 MiB chunked uploads (aligned to Google Drive's mandatory 256 KiB multiple)
/// - Native `sha256Checksum` + `size` + `trashed` integrity verification
/// - Authenticated streaming downloads for 1-tap Restore
/// - Encrypted manifest sync in Drive's hidden `appDataFolder`
public final class GoogleDriveProvider: CloudStorageProvider {
    public let providerID = "google_drive"
    public let displayName = "Google Drive (15 GB Free)"

    private let uploadBaseURL = "https://www.googleapis.com/upload/drive/v3/files"
    private let metadataBaseURL = "https://www.googleapis.com/drive/v3/files"
    private let manifestFilename = "vaultoffload_manifest_v1.vof"

    private let oauth: GoogleOAuthManager
    private let session: URLSession

    public init(oauth: GoogleOAuthManager, session: URLSession = .shared) {
        self.oauth = oauth
        self.session = session
    }

    public func isConnected() -> Bool {
        oauth.isConnected()
    }

    public func uploadFileResumable(
        fileURL: URL,
        totalBytes: Int64,
        encryptionMode: EncryptionMode,
        assetUUID: UUID,
        plainFilename: String?,
        chunkSizeBytes: Int,
        onProgress: (@Sendable (Double) -> Void)?
    ) async throws -> String {
        let token = try await oauth.freshAccessToken()
        let folderID = try await ensureFolderHierarchy(for: encryptionMode, token: token)

        let targetName: String = if encryptionMode == .vaultE2EE {
            "\(assetUUID.uuidString.lowercased()).vof"
        } else {
            (plainFilename ?? "\(assetUUID.uuidString).bin").replacingOccurrences(of: "/", with: "_")
        }

        // Step 1: Open resumable upload session directly with Google Drive
        var initReq = URLRequest(url: URL(string: "\(uploadBaseURL)?uploadType=resumable")!)
        initReq.httpMethod = "POST"
        initReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        initReq.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        initReq.setValue("application/octet-stream", forHTTPHeaderField: "X-Upload-Content-Type")
        initReq.setValue(String(totalBytes), forHTTPHeaderField: "X-Upload-Content-Length")

        let metadata: [String: Any] = [
            "name": targetName,
            "parents": [folderID],
            "appProperties": [
                "vaultoffload_asset_id": assetUUID.uuidString,
                "vaultoffload_mode": encryptionMode.rawValue,
            ],
        ]
        initReq.httpBody = try JSONSerialization.data(withJSONObject: metadata)

        let (initData, initResp) = try await session.data(for: initReq)
        guard let httpInit = initResp as? HTTPURLResponse, (200...299).contains(httpInit.statusCode) else {
            let code = (initResp as? HTTPURLResponse)?.statusCode ?? 0
            throw GoogleDriveError.httpError(code, String(data: initData, encoding: .utf8) ?? "")
        }
        guard let location = httpInit.value(forHTTPHeaderField: "Location"),
              let uploadURL = URL(string: location) else {
            throw GoogleDriveError.missingUploadLocation
        }

        // Step 2: Stream 256 KiB-aligned chunks from disk to Google Drive
        let reader = try FileHandle(forReadingFrom: fileURL)
        defer { try? reader.close() }

        var offset: Int64 = 0
        while offset < totalBytes {
            guard let chunk = try reader.read(upToCount: chunkSizeBytes), !chunk.isEmpty else {
                break
            }
            let endByte = offset + Int64(chunk.count) - 1
            var putReq = URLRequest(url: uploadURL)
            putReq.httpMethod = "PUT"
            putReq.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            putReq.setValue("bytes \(offset)-\(endByte)/\(totalBytes)", forHTTPHeaderField: "Content-Range")

            let (data, resp) = try await session.upload(for: putReq, from: chunk)
            guard let http = resp as? HTTPURLResponse else {
                throw GoogleDriveError.httpError(0, "Non-HTTP response")
            }

            if http.statusCode == 308 {
                offset = endByte + 1
                onProgress?(Double(offset) / Double(totalBytes))
                continue
            }
            if (200...201).contains(http.statusCode) {
                onProgress?(1.0)
                if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let fileID = json["id"] as? String {
                    return fileID
                }
                throw GoogleDriveError.missingFileID
            }
            throw GoogleDriveError.httpError(http.statusCode, String(data: data, encoding: .utf8) ?? "")
        }
        throw GoogleDriveError.missingFileID
    }

    public func verifyObject(cloudFileID: String) async throws -> CloudObjectReceipt {
        let token = try await oauth.freshAccessToken()
        let url = URL(string: "\(metadataBaseURL)/\(cloudFileID)?fields=id,size,sha256Checksum,trashed")!
        var req = URLRequest(url: url)
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            throw GoogleDriveError.httpError(code, String(data: data, encoding: .utf8) ?? "")
        }

        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = json["id"] as? String,
              let sha = json["sha256Checksum"] as? String,
              let rawSize = json["size"] as? String,
              let size = Int64(rawSize) else {
            throw GoogleDriveError.missingIntegrityMetadata
        }

        return CloudObjectReceipt(
            providerID: providerID,
            cloudFileID: id,
            sha256Checksum: sha.lowercased(),
            byteSize: size,
            isTrashed: (json["trashed"] as? Bool) ?? false
        )
    }

    public func downloadFile(
        cloudFileID: String,
        to destinationURL: URL,
        onProgress: (@Sendable (Double) -> Void)?
    ) async throws {
        let token = try await oauth.freshAccessToken()
        let url = URL(string: "\(metadataBaseURL)/\(cloudFileID)?alt=media")!
        var req = URLRequest(url: url)
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        let (tempURL, resp) = try await session.download(for: req)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw GoogleDriveError.httpError((resp as? HTTPURLResponse)?.statusCode ?? 0, "Download failed")
        }
        try? FileManager.default.removeItem(at: destinationURL)
        try FileManager.default.moveItem(at: tempURL, to: destinationURL)
        onProgress?(1.0)
    }

    public func syncEncryptedManifest(_ encryptedData: Data) async throws {
        let token = try await oauth.freshAccessToken()
        if let existingID = try await findAppDataManifestID(token: token) {
            var req = URLRequest(url: URL(string: "\(uploadBaseURL)/\(existingID)?uploadType=media")!)
            req.httpMethod = "PATCH"
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            let (_, resp) = try await session.upload(for: req, from: encryptedData)
            guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                throw GoogleDriveError.httpError((resp as? HTTPURLResponse)?.statusCode ?? 0, "Manifest update failed")
            }
            return
        }

        // Create new encrypted manifest inside Google Drive's hidden `appDataFolder`
        let boundary = "VaultOffload-\(UUID().uuidString)"
        var req = URLRequest(url: URL(string: "\(uploadBaseURL)?uploadType=multipart")!)
        req.httpMethod = "POST"
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("multipart/related; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")

        let metaJSON = try JSONSerialization.data(withJSONObject: [
            "name": manifestFilename,
            "parents": ["appDataFolder"],
        ])
        var body = Data()
        body.append(Data("--\(boundary)\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n".utf8))
        body.append(metaJSON)
        body.append(Data("\r\n--\(boundary)\r\nContent-Type: application/octet-stream\r\n\r\n".utf8))
        body.append(encryptedData)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))

        let (_, resp) = try await session.upload(for: req, from: body)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw GoogleDriveError.httpError((resp as? HTTPURLResponse)?.statusCode ?? 0, "Manifest create failed")
        }
    }

    public func fetchEncryptedManifest() async throws -> Data? {
        let token = try await oauth.freshAccessToken()
        guard let manifestID = try await findAppDataManifestID(token: token) else {
            return nil
        }
        var req = URLRequest(url: URL(string: "\(metadataBaseURL)/\(manifestID)?alt=media")!)
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw GoogleDriveError.httpError((resp as? HTTPURLResponse)?.statusCode ?? 0, "Manifest download failed")
        }
        return data
    }

    // MARK: - Private Folder & Manifest Helpers

    private func ensureFolderHierarchy(for mode: EncryptionMode, token: String) async throws -> String {
        let rootID = try await findOrCreateFolder(name: "VaultOffload", parentID: nil, token: token)
        let subName = mode == .vaultE2EE ? "EncryptedVault" : "DirectMedia"
        return try await findOrCreateFolder(name: subName, parentID: rootID, token: token)
    }

    private func findOrCreateFolder(name: String, parentID: String?, token: String) async throws -> String {
        var q = "mimeType='application/vnd.google-apps.folder' and name='\(name)' and trashed=false"
        if let parentID {
            q += " and '\(parentID)' in parents"
        }
        var comps = URLComponents(string: metadataBaseURL)!
        comps.queryItems = [
            URLQueryItem(name: "q", value: q),
            URLQueryItem(name: "fields", value: "files(id)"),
        ]
        var listReq = URLRequest(url: comps.url!)
        listReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (listData, _) = try await session.data(for: listReq)
        if let json = try? JSONSerialization.jsonObject(with: listData) as? [String: Any],
           let files = json["files"] as? [[String: Any]],
           let existingID = files.first?["id"] as? String {
            return existingID
        }

        var createReq = URLRequest(url: URL(string: metadataBaseURL)!)
        createReq.httpMethod = "POST"
        createReq.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        createReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var body: [String: Any] = [
            "name": name,
            "mimeType": "application/vnd.google-apps.folder",
        ]
        if let parentID { body["parents"] = [parentID] }
        createReq.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (createData, resp) = try await session.data(for: createReq)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode),
              let json = try? JSONSerialization.jsonObject(with: createData) as? [String: Any],
              let createdID = json["id"] as? String else {
            throw GoogleDriveError.httpError((resp as? HTTPURLResponse)?.statusCode ?? 0, "Folder creation failed")
        }
        return createdID
    }

    private func findAppDataManifestID(token: String) async throws -> String? {
        var comps = URLComponents(string: metadataBaseURL)!
        comps.queryItems = [
            URLQueryItem(name: "spaces", value: "appDataFolder"),
            URLQueryItem(name: "q", value: "name='\(manifestFilename)' and trashed=false"),
            URLQueryItem(name: "fields", value: "files(id)"),
        ]
        var req = URLRequest(url: comps.url!)
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (data, _) = try await session.data(for: req)
        if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let files = json["files"] as? [[String: Any]],
           let id = files.first?["id"] as? String {
            return id
        }
        return nil
    }
}
