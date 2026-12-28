import Foundation
import CoreFoundation

struct TokenResponse: Decodable, Sendable {
    let access_token: String
    let refresh_token: String?
    let Key: String?
    let PrivateKey: String?
}

struct RefreshRevoked: Error {}

struct TwoFactorRequired: Error {
    let providers: [Int]
}

final class VaultAPI: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    let base: URL
    // Set before the first authenticated operation on this short-lived client.
    var validateSession: (@MainActor @Sendable () async throws -> Void)?

    static func canonicalServer(_ server: String) throws -> String {
        guard var url = URLComponents(string: server.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else {
            throw VaultError.message("Enter an HTTPS server URL.")
        }
        url.scheme = "https"
        url.host = host.lowercased()
        if url.port == 443 { url.port = nil }
        guard var canonical = url.url?.standardized.absoluteString else { throw VaultSyncIssue.signInRequired }
        while canonical.hasSuffix("/") { canonical.removeLast() }
        return canonical
    }
    private let protocolClasses: [AnyClass]?
    private let receivedStatus: (@Sendable (Int) -> Void)?
    private let transfersLock = NSLock()
    private var transfers: [UUID: BoundedHTTP] = [:]
    private var closed = false
    private func configuration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        if let protocolClasses { config.protocolClasses = protocolClasses }
        config.urlCache = nil; config.httpCookieStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 30; config.timeoutIntervalForResource = 60
        return config
    }
    private func bounded(_ request: URLRequest, limit: Int, refreshing: Bool = false, upload: Data? = nil,
                         progress: (@Sendable (Double) -> Void)? = nil) async throws -> (Data, URLResponse) {
        try await validateSession?()
        let id = UUID(), transfer = BoundedHTTP(limit: limit, upload: upload, progress: progress,
            preserveUnauthorized: refreshing, receivedStatus: receivedStatus)
        let allowed = transfersLock.withLock {
            guard !closed else { return false }
            // A submitted refresh can rotate the only durable credential. Its
            // owner awaits it even when close() cancels ordinary sync reads.
            if !refreshing { transfers[id] = transfer }
            return true
        }
        guard allowed else { throw CancellationError() }
        defer { _ = transfersLock.withLock { transfers.removeValue(forKey: id) } }
        return try await transfer.data(for: request, configuration: configuration())
    }

    init(server: String, protocolClasses: [AnyClass]? = nil, receivedStatus: (@Sendable (Int) -> Void)? = nil) throws {
        self.protocolClasses = protocolClasses
        self.receivedStatus = receivedStatus
        guard let url = URL(string: try Self.canonicalServer(server)) else {
            throw VaultError.message("Enter an HTTPS server URL.")
        }
        base = url
    }

    func close() {
        let active = transfersLock.withLock { closed = true; return Array(transfers.values) }
        active.forEach { $0.cancel() }
    }

    // Do not forward credentials or bearer tokens through redirects.
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func prelogin(email: String) async throws -> KDFSettings {
        let data = try await request("identity/accounts/prelogin", json: ["email": email])
        return try JSONDecoder().decode(KDFSettings.self, from: data)
    }

    func login(email: String, hash: String, code: String?, provider: Int) async throws -> TokenResponse {
        var fields = ["grant_type": "password", "username": email, "password": hash,
                      "scope": "api offline_access", "client_id": Self.clientID, "deviceType": Self.deviceType,
                      "deviceIdentifier": Self.deviceID, "deviceName": "Vault"]
        if let code, !code.isEmpty {
            fields["twoFactorToken"] = code
            fields["twoFactorProvider"] = String(provider)
            fields["twoFactorRemember"] = "0"
        }
        return try JSONDecoder().decode(TokenResponse.self, from: await request("identity/connect/token", form: fields))
    }

    func refresh(_ token: String) async throws -> TokenResponse {
        try JSONDecoder().decode(TokenResponse.self, from: await request("identity/connect/token", form: [
            "grant_type": "refresh_token", "refresh_token": token, "client_id": Self.clientID
        ]))
    }

    func accountRevision(token: String) async throws -> Data { try await request("api/accounts/revision-date", token: token) }

    func sync(token: String) async throws -> Data { try await request("api/sync", token: token) }

    func folder(id: String, token: String) async throws -> Data {
        guard UUID(uuidString: id) != nil else { throw VaultError.message("Invalid folder.") }
        return try await request("api/folders/" + id, token: token)
    }
    func deleteFolder(id: String, token: String) async throws {
        guard UUID(uuidString: id) != nil else { throw VaultError.message("Invalid folder.") }
        _ = try await request("api/folders/" + id, token: token, method: "DELETE")
    }
    func saveFolder(id: String?, encryptedName: String, token: String) async throws -> Data {
        if let id, UUID(uuidString: id) == nil { throw VaultError.message("Invalid folder.") }
        return try await request("api/folders" + (id.map { "/" + $0 } ?? ""),
            json: ["name": encryptedName], token: token, method: id == nil ? "POST" : "PUT")
    }

    func cipher(id: String, token: String) async throws -> Data {
        guard UUID(uuidString: id) != nil else { throw VaultError.message("Invalid item identifier.") }
        return try await request("api/ciphers/" + id, token: token)
    }

    func createCipher(payload: Data, token: String) async throws -> Data {
        try await request("api/ciphers", token: token, body: payload, method: "POST")
    }

    func duplicateCipher(payload: Data, token: String) async throws -> Data {
        let cipher = try JSONSerialization.jsonObject(with: payload) as? [String: Any] ?? [:]
        let body = try JSONSerialization.data(withJSONObject: ["cipher": cipher,
            "collectionIds": cipher["collectionIds"] as? [String] ?? []])
        return try await request("api/ciphers/create", token: token, body: body, method: "POST")
    }

    func updateCipher(id: String, payload: Data, token: String) async throws -> Data {
        guard UUID(uuidString: id) != nil else { throw VaultError.message("Invalid item identifier.") }
        return try await request("api/ciphers/" + id, token: token, body: payload, method: "PUT")
    }

    /// PUT /delete is soft delete. POST /delete and DELETE /ciphers/id are permanent.
    func setTrashed(id: String, trashed: Bool, token: String) async throws {
        guard UUID(uuidString: id) != nil else { throw VaultError.message("Invalid item identifier.") }
        _ = try await request("api/ciphers/" + id + (trashed ? "/delete" : "/restore"), token: token, method: "PUT")
    }

    func websiteIcon(host: String) async throws -> Data {
        guard WebsiteIconPreference.enabled() else { throw CancellationError() }
        guard WebsiteIconDomain.isValid(host) else { throw VaultError.message("Invalid website domain.") }
        let url = base.appendingPathComponent("icons").appendingPathComponent(host).appendingPathComponent("icon.png")
        let (data, response) = try await bounded(URLRequest(url: url), limit: 256 * 1_024)
        guard let response = response as? HTTPURLResponse, response.statusCode == 200 else { throw VaultError.message("Website icon unavailable.") }
        return data
    }

    static let syncLimit = 64 * 1_024 * 1_024
    static let responseLimit = 4 * 1_024 * 1_024
    static let attachmentLimit = AttachmentUpload.encryptedLimit

    static func checkedAttachmentURL(_ value: String, server: URL) throws -> URL {
        guard let url = URL(string: value, relativeTo: server)?.absoluteURL,
              url.scheme == "https", url.host?.lowercased() == server.host?.lowercased(),
              (url.port ?? 443) == (server.port ?? 443), url.user == nil, url.password == nil,
              url.fragment == nil else {
            throw VaultError.message("Attachments must be served over HTTPS by your vault server.")
        }
        return url
    }

    func attachment(cipherID: String, attachmentID: String, token: String) async throws -> Data {
        guard UUID(uuidString: cipherID) != nil, !attachmentID.isEmpty,
              attachmentID.utf8.count <= 128,
              attachmentID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else {
            throw VaultError.message("Invalid attachment identifier.")
        }
        struct Download: Decodable { let id: String; let url: String }
        let metadata = try JSONDecoder().decode(Download.self, from: await request(
            "api/ciphers/" + cipherID + "/attachment/" + attachmentID, token: token))
        guard metadata.id == attachmentID else { throw VaultError.message("The server returned a different attachment.") }
        let url = try Self.checkedAttachmentURL(metadata.url, server: base)
        // Vaultwarden's attachment URL is signed. Never put the account bearer
        // token on a download URL or follow redirects. No download-to-file API.
        let (data, response) = try await bounded(URLRequest(url: url), limit: Self.attachmentLimit)
        guard let response = response as? HTTPURLResponse, response.statusCode == 200 else {
            throw VaultError.message("Could not download the attachment. Sync and retry.")
        }
        return data
    }

    struct AttachmentReservation: Decodable, Sendable {
        let attachmentId: String
        let fileUploadType: Int
        let url: String
        let cipherResponse: EncryptedCipher
    }

    static func attachmentPath(cipherID: String, attachmentID: String) throws -> String {
        guard UUID(uuidString: cipherID) != nil, !attachmentID.isEmpty,
              attachmentID.utf8.count <= 128,
              attachmentID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else {
            throw VaultError.message("Invalid attachment identifier.")
        }
        return "api/ciphers/" + cipherID + "/attachment/" + attachmentID
    }

    func reserveAttachment(cipherID: String, fileName: String, key: String, size: Int,
                           token: String) async throws -> AttachmentReservation {
        guard UUID(uuidString: cipherID) != nil, size >= 0, size <= Self.attachmentLimit else {
            throw VaultError.message("Invalid attachment upload.")
        }
        let body = try JSONSerialization.data(withJSONObject: ["fileName": fileName, "key": key, "fileSize": size])
        let result = try JSONDecoder().decode(AttachmentReservation.self, from: await request(
            "api/ciphers/" + cipherID + "/attachment/v2", token: token, body: body))
        _ = try Self.attachmentPath(cipherID: cipherID, attachmentID: result.attachmentId)
        // Vaultwarden's direct endpoint is fixed. Never send a token or body to
        // an arbitrary URL from a reservation (including a different same-host path).
        guard result.fileUploadType == 0,
              result.url == "/ciphers/" + cipherID + "/attachment/" + result.attachmentId else {
            throw VaultError.message("This server uses an unsupported attachment upload endpoint.")
        }
        return result
    }

    static func attachmentBody(encrypted: Data, boundary: String) -> Data {
        // The real filename is encrypted in the reservation, never in HTTP headers.
        var body = Data(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"data\"; filename=\"attachment\"\r\nContent-Type: application/octet-stream\r\n\r\n").utf8)
        body.append(encrypted)
        body.append(Data(("\r\n--" + boundary + "--\r\n").utf8))
        return body
    }

    func uploadAttachment(cipherID: String, attachmentID: String, encrypted: Data, token: String,
                          progress: @escaping @Sendable (Double) -> Void) async throws {
        guard encrypted.count <= Self.attachmentLimit else { throw VaultError.message("This attachment is too large.") }
        let path = try Self.attachmentPath(cipherID: cipherID, attachmentID: attachmentID)
        var request = URLRequest(url: base.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        let boundary = "Vault-" + UUID().uuidString
        request.setValue("multipart/form-data; boundary=" + boundary, forHTTPHeaderField: "Content-Type")
        // The reply is ignored, but its size is bounded like every other response.
        let (_, response) = try await bounded(request, limit: Self.responseLimit,
            upload: Self.attachmentBody(encrypted: encrypted, boundary: boundary), progress: progress)
        guard let response = response as? HTTPURLResponse, (200..<300).contains(response.statusCode) else {
            throw VaultError.message("The file upload was not confirmed. Sync and check the attachment before trying again.")
        }
        progress(1)
    }

    func removeAttachment(cipherID: String, attachmentID: String, token: String) async throws {
        let path = try Self.attachmentPath(cipherID: cipherID, attachmentID: attachmentID)
        _ = try await request(path, token: token, method: "DELETE")
    }

    private func request(_ path: String, json: [String: String]? = nil,
                         form: [String: String]? = nil, token: String? = nil,
                         body: Data? = nil, method: String? = nil) async throws -> Data {
        var request = URLRequest(url: base.appendingPathComponent(path))
        request.setValue("Vault/" + (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development"), forHTTPHeaderField: "User-Agent")
        request.setValue("2026.6.0", forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue(Self.clientID, forHTTPHeaderField: "Bitwarden-Client-Name")
        if let token { request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization") }
        if let method { request.httpMethod = method }
        if let json {
            request.httpMethod = method ?? "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: json)
        }
        if let form {
            request.httpMethod = method ?? "POST"
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
            request.httpBody = form.sorted { $0.key < $1.key }.map {
                $0.key.addingPercentEncoding(withAllowedCharacters: allowed)! + "=" +
                $0.value.addingPercentEncoding(withAllowedCharacters: allowed)!
            }.joined(separator: "&").data(using: .utf8)
        }
        if let body {
            request.httpBody = body
            request.httpMethod = method ?? "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let refreshing = form?["grant_type"] == "refresh_token"
        let (data, response) = try await bounded(request, limit: path == "api/sync" ? Self.syncLimit : Self.responseLimit,
                                                refreshing: refreshing)
        guard let response = response as? HTTPURLResponse else { throw VaultError.message("No server response.") }
        guard (200..<300).contains(response.statusCode) else {
            let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            if refreshing {
                if response.statusCode == 401 { throw RefreshRevoked() }
                // URLSession reports transport failures separately. For an
                // unencoded body also reject a short, parseable JSON prefix.
                if response.statusCode == 400, body?["error"] as? String == "invalid_grant",
                   response.expectedContentLength < 0 || response.expectedContentLength == data.count ||
                   response.value(forHTTPHeaderField: "Content-Encoding") != nil {
                    throw RefreshRevoked()
                }
            }
            if let body, response.statusCode == 400, let providers = Self.twoFactorProviders(body) {
                throw TwoFactorRequired(providers: providers)
            }
            // Never surface raw server responses, which may contain secrets.
            throw VaultHTTPError(status: response.statusCode, updating: method == "PUT")
        }
        return data
    }

    static func twoFactorProviders(_ body: [String: Any]) -> [Int]? {
        var values = Set<Int>()
        for value in body["TwoFactorProviders"] as? [Any] ?? [] {
            if let text = value as? String, let id = Int(text), (0...100).contains(id) { values.insert(id) }
            else if let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
                    number.doubleValue == Double(number.intValue), (0...100).contains(number.intValue) { values.insert(number.intValue) }
        }
        for key in (body["TwoFactorProviders2"] as? [String: Any] ?? [:]).keys {
            if let id = Int(key), (0...100).contains(id) { values.insert(id) }
        }
        return values.isEmpty ? nil : values.sorted()
    }

    #if os(macOS)
    static let clientID = "desktop"
    static let deviceType = "7" // Bitwarden DeviceType.MacOsDesktop
    #else
    static let clientID = "mobile"
    static let deviceType = "1" // Bitwarden DeviceType.iOS
    #endif
    private static var deviceID: String {
        if let id = UserDefaults.standard.string(forKey: "deviceIdentifier") { return id }
        let id = UUID().uuidString
        UserDefaults.standard.set(id, forKey: "deviceIdentifier")
        return id
    }
}
