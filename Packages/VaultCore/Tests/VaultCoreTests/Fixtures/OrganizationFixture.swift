import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless OrganizationTests and the app-hosted OrganizationViewTests.
@MainActor class OrganizationFixture: XCTestCase {
    let userID = "060000fb-0922-4dd3-b170-6e15cb5df8c8"
    let collectionID = "00000000-0000-0000-0000-000000000040"
    let itemID = "00000000-0000-0000-0000-000000000041"
    let connection = DatabaseConnection(driver: "postgresql", host: "db.example.test", port: 5432,
        database: "orbit", username: "reader", password: "public-database-test-password", tls: "verify-full")
    func client() async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        let kdf = Kdf.pbkdf2(iterations: 600_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(userId: userID, kdfParams: kdf,
            email: TEST_EMAIL, accountCryptographicState: .v1(privateKey: ORG_TEST_PRIVATE_KEY),
            method: .masterPasswordUnlock(password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: kdf, masterKeyWrappedUserKey: ORG_TEST_WRAPPED_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        return client
    }

    func fixture(client: Client, login: Bool = false, ssh: SshKeyView? = nil) async throws -> [String: Any] {
        try await client.crypto().initializeOrgCrypto(req: InitOrgCryptoRequest(organizationKeys: [ORG_TEST_ID: ORG_TEST_KEY]))
        let collection = try client.collections().encrypt(collectionView: CollectionView(id: collectionID,
            organizationId: ORG_TEST_ID, name: "Production", externalId: nil,
            hidePasswords: false, readOnly: true, manage: false, type: .sharedCollection))
        let view = CipherView(id: itemID, organizationId: ORG_TEST_ID, folderId: nil, collectionIds: [collectionID],
            key: nil, name: "Orbit production", notes: "Public database fixture", type: ssh != nil ? .sshKey : login ? .login : .secureNote,
            login: login ? LoginView(username: "public@example.test", password: "public-org-password",
                passwordRevisionDate: nil, uris: [LoginUriView(uri: "https://example.test", match: .host, uriChecksum: nil)],
                totp: "JBSWY3DPEHPK3PXP", autofillOnPageLoad: nil, fido2Credentials: nil) : nil,
            identity: nil, card: nil, secureNote: login || ssh != nil ? nil : SecureNoteView(type: .generic), sshKey: ssh,
            bankAccount: nil, driversLicense: nil, passport: nil, favorite: false, reprompt: .none,
            organizationUseTotp: false, edit: false, permissions: nil, viewPassword: true,
            localData: nil, attachments: nil, attachmentDecryptionFailures: nil, fields: connection.fields,
            passwordHistory: nil, creationDate: .now, deletedDate: nil, revisionDate: .now, archivedDate: nil, partial: false)
        let cipher = try await client.vault().ciphers().encrypt(cipherView: view).cipher
        let fields = (cipher.fields ?? []).map { ["name": $0.name as Any, "value": $0.value as Any, "type": $0.type.rawValue] as [String: Any] }
        var item: [String: Any] = ["id": itemID, "organizationId": ORG_TEST_ID, "collectionIds": [collectionID],
            "name": cipher.name as Any, "notes": cipher.notes as Any, "type": 2, "secureNote": ["type": 0],
            "fields": fields, "edit": false, "viewPassword": true, "revisionDate": "2026-10-11T00:00:00Z"]
        item["key"] = cipher.key
        if let ssh = cipher.sshKey {
            item["type"] = 5; item.removeValue(forKey: "secureNote")
            item["sshKey"] = ["privateKey": ssh.privateKey, "publicKey": ssh.publicKey as Any, "keyFingerprint": ssh.fingerprint as Any]
        }
        if let login = cipher.login {
            item["type"] = 1; item.removeValue(forKey: "secureNote")
            item["login"] = ["username": login.username as Any, "password": login.password as Any, "totp": login.totp as Any,
                             "uris": (login.uris ?? []).map { ["uri": $0.uri as Any, "match": 1, "uriChecksum": $0.uriChecksum as Any] }]
        }
        let personal = try await LoginDraft.payload(raw: nil,
            draft: LoginDraft(name: "Personal", username: "public", password: "public-password"), client: client)
        return ["profile": ["id": userID, "organizations": [["id": ORG_TEST_ID, "name": "Orbit", "key": ORG_TEST_KEY, "status": 2, "enabled": true]]],
            "collections": [["id": collectionID, "organizationId": ORG_TEST_ID, "name": collection.name,
                "readOnly": true, "hidePasswords": false, "manage": false]],
            "ciphers": [item, try JSONSerialization.jsonObject(with: personal)]]
    }

    func cache(_ root: [String: Any]) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: ORG_TEST_WRAPPED_KEY, encryptedPrivateKey: ORG_TEST_PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: root), syncedAt: .now)
    }

    func read(_ root: [String: Any], client: Client, scope: VaultReadScope = .fullVault) async throws -> VaultReader.Result {
        let cache = try cache(root)
        return try await VaultReader.read(client: client, response: cache.response(), scope: scope, vault: cache)
    }

    func editableServer(login: Bool = true, missingTLS: Bool = false) async throws -> SharedEditHarness {
        let sdk = try await client()
        var root = try await fixture(client: sdk, login: login)
        var ciphers = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        let fields = try XCTUnwrap(ciphers[0]["fields"] as? [[String: Any]])
        ciphers[0]["fields"] = missingTLS ? Array(fields.dropLast()) : []
        ciphers[0]["edit"] = true
        ciphers[0]["opaqueFutureCiphertext"] = ciphers[0]["notes"]
        root["ciphers"] = ciphers
        var collections = try XCTUnwrap(root["collections"] as? [[String: Any]])
        collections[0]["readOnly"] = false; root["collections"] = collections
        let server = try SharedEditHarness(root: root, cache: cache)
        await server.vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(server.vault.isUnlocked, server.vault.error ?? "")
        XCTAssertTrue(server.vault.items.first(where: { $0.id == itemID })?.sharedEditable == true)
        return server
    }
}

@MainActor final class SharedEditHarness {
    var root: [String: Any]
    var disk: EncryptedVault
    var vault: VaultSession!
    var online = true
    var writes = 0
    var revocations = 0
    var lostReply = false
    var failPersist = false
    var afterWrite: (() -> Void)?
    let directory: URL
    var recovery: VaultWriteRecovery { .init(directory: directory) }
    var pending: VaultPendingStore { .init(directory: directory) }
    var ciphers: [[String: Any]] {
        get { root["ciphers"] as! [[String: Any]] }
        set { root["ciphers"] = newValue }
    }
    static func data(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value) }
    init(root: [String: Any], cache: ([String: Any]) throws -> EncryptedVault) throws {
        self.root = root; disk = try cache(root)
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: { self.revocations += 1 }, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [SharedEditingProtocol.self]) },
            loadCache: { self.disk }, persistCache: { if self.failPersist { throw CocoaError(.fileWriteUnknown) }; self.disk = $0 }, refreshToken: { "public-token" }, localPreferences: nil)
        SharedEditingProtocol.handler = { [self] request in
            guard online else { throw URLError(.notConnectedToInternet) }
            let path = request.url!.path
            if path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if path == "/api/accounts/revision-date" { return (200, Data("1".utf8)) }
            if path == "/api/sync" { return (200, try Self.data(self.root)) }
            if request.httpMethod == "GET" {
                let rows = path.hasPrefix("/api/folders/") ? self.root["folders"] as? [[String: Any]] ?? [] : ciphers
                guard let row = rows.first(where: { $0["id"] as? String == request.url!.lastPathComponent }) else { return (404, Data()) }
                return (200, try Self.data(row))
            }
            writes += 1
            let body = try XCTUnwrap(JSONSerialization.jsonObject(with: SharedEditingProtocol.body(request)) as? [String: Any])
            var saved = path == "/api/ciphers/create" ? try XCTUnwrap(body["cipher"] as? [String: Any]) : body
            if path == "/api/ciphers/create" {
                XCTAssertEqual(body["collectionIds"] as? [String], saved["collectionIds"] as? [String]); saved["id"] = UUID().uuidString
                // Like Vaultwarden, the reply carries the member's rights on the new item.
                saved["edit"] = saved["edit"] ?? true; saved["viewPassword"] = saved["viewPassword"] ?? true
            }
            saved["revisionDate"] = String(format: "2026-10-13T02:00:%02dZ", writes)
            var values = ciphers; values.removeAll { $0["id"] as? String == saved["id"] as? String }; values.append(saved); ciphers = values
            afterWrite?()
            if lostReply { throw URLError(.networkConnectionLost) }
            return (200, try Self.data(saved))
        }
    }
    func close() { vault.lock(); SharedEditingProtocol.handler = nil; try? FileManager.default.removeItem(at: directory) }
}

final class SharedEditingProtocol: URLProtocol, @unchecked Sendable {
    @MainActor static var handler: ((URLRequest) throws -> (Int, Data))?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reference = FixtureProtocolReference(value: self)
        Task { @MainActor in reference.value.respond() }
    }
    @MainActor private func respond() {
            do {
                let (status, data) = try SharedEditingProtocol.handler!(request)
                client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
            } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
    static func body(_ request: URLRequest) throws -> Data {
        if let bytes = request.httpBody { return bytes }
        let stream = try XCTUnwrap(request.httpBodyStream); stream.open(); defer { stream.close() }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            guard count >= 0 else { throw URLError(.cannotDecodeRawData) }
            if count == 0 { break }; data.append(buffer, count: count)
        }
        return data
    }
}
