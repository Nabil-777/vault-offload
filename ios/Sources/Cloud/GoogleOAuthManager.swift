import CryptoKit
import Foundation
import Security
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

public enum GoogleOAuthError: Error, LocalizedError {
    case notConnected
    case missingClientID
    case authorizationCancelled
    case missingAuthorizationCode
    case tokenExchangeFailed(Int)

    public var errorDescription: String? {
        switch self {
        case .notConnected:
            return "Google Drive is not connected. Sign in from the Security & Config tab."
        case .missingClientID:
            return "GOOGLE_IOS_CLIENT_ID is missing from Secrets.xcconfig."
        case .authorizationCancelled:
            return "Google sign-in was cancelled."
        case .missingAuthorizationCode:
            return "Google sign-in callback did not include an authorization code."
        case .tokenExchangeFailed(let code):
            return "Google OAuth token exchange failed with HTTP \(code)."
        }
    }
}

/// 100% On-Device Google OAuth2 + PKCE (S256) manager.
///
/// Zero Backend Needed:
/// - Uses iOS native `ASWebAuthenticationSession` with `com.googleusercontent.apps.<REVERSED_ID>:/oauth2redirect`.
/// - Requests ONLY least-privilege scopes:
///   - `drive.file`: only files/folders created by VaultOffload
///   - `drive.appdata`: hidden app folder for syncing the encrypted Vault manifest
/// - Stores the Google `refresh_token` directly in the iOS Keychain (`ThisDeviceOnly`).
public final class GoogleOAuthManager: Sendable {
    public static let authorizationEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
    public static let tokenEndpoint = "https://oauth2.googleapis.com/token"
    public static let revocationEndpoint = "https://oauth2.googleapis.com/revoke"
    public static let scopes = [
        "https://www.googleapis.com/auth/drive.file",
        "https://www.googleapis.com/auth/drive.appdata",
    ]

    private let clientID: String
    private let keychainService: String
    private let refreshTokenAccount = "google.oauth.refresh_token.v1"
    private let session: URLSession

    public init(
        clientID: String,
        keychainService: String,
        session: URLSession = .shared
    ) {
        self.clientID = clientID
        self.keychainService = keychainService
        self.session = session
    }

    public var reversedClientIDScheme: String {
        let prefix = clientID.replacingOccurrences(of: ".apps.googleusercontent.com", with: "")
        return "com.googleusercontent.apps.\(prefix)"
    }

    public var redirectURI: String {
        "\(reversedClientIDScheme):/oauth2redirect"
    }

    public func isConnected() -> Bool {
        (try? loadRefreshToken()) != nil
    }

    /// Generates PKCE `code_verifier`, `S256` challenge, and Google authorization URL.
    public func buildAuthorizationRequest() throws -> (url: URL, codeVerifier: String, state: String) {
        guard !clientID.isEmpty, !clientID.hasPrefix("YOUR_") else {
            throw GoogleOAuthError.missingClientID
        }
        let verifier = Self.randomURLSafeString(byteCount: 64)
        let challenge = Self.s256Challenge(for: verifier)
        let state = Self.randomURLSafeString(byteCount: 24)

        var components = URLComponents(string: Self.authorizationEndpoint)!
        components.queryItems = [
            URLQueryItem(name: "client_id", value: clientID),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "scope", value: Self.scopes.joined(separator: " ")),
            URLQueryItem(name: "access_type", value: "offline"),
            URLQueryItem(name: "prompt", value: "consent"),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "code_challenge", value: challenge),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        return (components.url!, verifier, state)
    }

    /// Exchanges the OAuth authorization code + PKCE verifier directly with Google (no client secret needed on iOS PKCE!).
    public func exchangeAuthorizationCode(_ code: String, codeVerifier: String) async throws -> String {
        var req = URLRequest(url: URL(string: Self.tokenEndpoint)!)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")

        let params: [String: String] = [
            "client_id": clientID,
            "code": code,
            "code_verifier": codeVerifier,
            "redirect_uri": redirectURI,
            "grant_type": "authorization_code",
        ]
        req.httpBody = Self.formEncode(params)

        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw GoogleOAuthError.tokenExchangeFailed((response as? HTTPURLResponse)?.statusCode ?? 0)
        }
        let payload = try JSONDecoder().decode(TokenResponse.self, from: data)
        if let refresh = payload.refreshToken {
            try saveRefreshToken(refresh)
        }
        return payload.accessToken
    }

    /// Fetches a fresh short-lived Google Drive access token using the Keychain-stored refresh token.
    public func freshAccessToken() async throws -> String {
        guard let refreshToken = try loadRefreshToken() else {
            throw GoogleOAuthError.notConnected
        }
        var req = URLRequest(url: URL(string: Self.tokenEndpoint)!)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = Self.formEncode([
            "client_id": clientID,
            "refresh_token": refreshToken,
            "grant_type": "refresh_token",
        ])

        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw GoogleOAuthError.tokenExchangeFailed((response as? HTTPURLResponse)?.statusCode ?? 0)
        }
        let payload = try JSONDecoder().decode(TokenResponse.self, from: data)
        return payload.accessToken
    }

    public func disconnect() async {
        if let refresh = try? loadRefreshToken() {
            var req = URLRequest(url: URL(string: "\(Self.revocationEndpoint)?token=\(refresh)")!)
            req.httpMethod = "POST"
            _ = try? await session.data(for: req)
        }
        deleteRefreshToken()
    }

    /// Parses the OAuth callback URL returned by `ASWebAuthenticationSession` and exchanges
    /// the authorization code + PKCE verifier directly with Google.
    public func completeSignIn(callbackURL: URL, expectedState: String, codeVerifier: String) async throws {
        guard let components = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false),
              let state = components.queryItems?.first(where: { $0.name == "state" })?.value,
              state == expectedState,
              let code = components.queryItems?.first(where: { $0.name == "code" })?.value else {
            throw GoogleOAuthError.missingAuthorizationCode
        }
        _ = try await exchangeAuthorizationCode(code, codeVerifier: codeVerifier)
    }

    // MARK: - Keychain Persistence (ThisDeviceOnly)

    private func saveRefreshToken(_ token: String) throws {
        deleteRefreshToken()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: refreshTokenAccount,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: Data(token.utf8),
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    private func loadRefreshToken() throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: refreshTokenAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError.unexpectedStatus(status)
        }
        return String(data: data, encoding: .utf8)
    }

    private func deleteRefreshToken() {
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: refreshTokenAccount,
        ] as CFDictionary)
    }

    // MARK: - PKCE & Encoding Helpers

    private struct TokenResponse: Decodable {
        let accessToken: String
        let refreshToken: String?
        let expiresIn: Int?

        enum CodingKeys: String, CodingKey {
            case accessToken = "access_token"
            case refreshToken = "refresh_token"
            case expiresIn = "expires_in"
        }
    }

    private static func randomURLSafeString(byteCount: Int) -> String {
        let bytes = (0..<byteCount).map { _ in UInt8.random(in: 0...255) }
        return Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func s256Challenge(for verifier: String) -> String {
        let hash = SHA256.hash(data: Data(verifier.utf8))
        return Data(hash).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func formEncode(_ params: [String: String]) -> Data {
        var components = URLComponents()
        components.queryItems = params.map { URLQueryItem(name: $0.key, value: $0.value) }
        return Data((components.percentEncodedQuery ?? "").utf8)
    }
}
