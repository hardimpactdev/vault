import XCTest
import CryptoKit
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless OfflineEditingTests and the app-hosted OfflineEditingViewTests.
@MainActor class OfflineEditingFixture: XCTestCase {
    let itemID = "00000000-0000-0000-0000-000000000071"
    let revision = "2026-10-12T00:00:00Z"
    var directory: URL!
    var disk: EncryptedVault!
    var server: [[String: Any]] = []
    var vault: VaultSession!
    var sdk: Client!
    var serverAccountID = "00000000-0000-0000-0000-000000000001"
    var serverFolders: [[String: Any]] = []
    var failWriteNumber: Int?
    var afterWrite: (() -> Void)?
    var writes = 0
    var online = false
    var lostReply = false
    var failCache = false
    var failBeforeCommit = false
    var failAfterWrite = false
    var lockDuringWrite = false
    var lockDuringRead = false
    var recovery: VaultWriteRecovery { .init(directory: directory) }
    var pendingURL: URL { directory.appendingPathComponent("pending-changes-v1.json") }
    var store: VaultPendingStore { .init(directory: directory) }
    var draft: LoginDraft { LoginDraft(name: "Public offline login", username: "public@example.com", password: "public-new-password", notes: "public-private-note", websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP") }
    func data(_ object: Any) throws -> Data { try JSONSerialization.data(withJSONObject: object) }

    func cache(_ ciphers: [[String: Any]], key: String = MASTER_KEY_WRAPPED_USER_KEY) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: key, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": serverAccountID], "ciphers": ciphers, "folders": serverFolders]), syncedAt: .now)
    }

    func session(readScope: VaultReadScope = .fullVault,
                         limit: Int = VaultPendingStore.defaultLimit,
                         readPending: @escaping (URL) throws -> Data = { try Data(contentsOf: $0) }) -> VaultSession {
        VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, readScope: readScope, recovery: recovery, pendingStoreLimit: limit, readPending: readPending,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [OfflineProtocol.self]) },
            loadCache: { self.disk }, persistCache: { value in
                if self.failCache { throw VaultError.message("Public cache failure") }; self.disk = value
            }, refreshToken: { "public-token" }, localPreferences: nil)
    }

    override func setUp() async throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        sdk = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        sdk.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await sdk.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(password: TEST_PASSWORD,
                masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        var initial = draft; initial.password = "public-old-password"
        let initialPayload = try await LoginDraft.payload(raw: nil, draft: initial, client: sdk)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: initialPayload) as? [String: Any])
        object["id"] = itemID; object["revisionDate"] = revision
        object["opaqueFutureCiphertext"] = object["notes"]
        server = [object]; disk = try cache(server)
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        OfflineProtocol.handler = { [self] request in
            guard online else { throw URLError(.notConnectedToInternet) }
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.url?.path == "/api/accounts/revision-date" { return (200, Data("1".utf8)) }
            if request.url?.path == "/api/sync" { return (200, try cache(server).sync) }
            let id = request.url!.lastPathComponent
            if request.httpMethod == "GET" {
                if lockDuringRead { vault.lock() }
                guard let cipher = server.first(where: { $0["id"] as? String == id }) else { return (404, Data()) }
                return (200, try data(cipher))
            }
            writes += 1
            if failBeforeCommit || failWriteNumber == writes { throw URLError(.networkConnectionLost) }
            if request.url!.path.hasPrefix("/api/folders/"), request.httpMethod == "DELETE" {
                serverFolders.removeAll { $0["id"] as? String == id }
                for i in server.indices where server[i]["folderId"] as? String == id { server[i]["folderId"] = NSNull() }
                afterWrite?()
                if lostReply { throw URLError(.networkConnectionLost) }
                return (200, Data())
            }
            if request.url!.path.hasSuffix("/delete") || request.url!.path.hasSuffix("/restore"), request.httpMethod == "PUT" {
                let cipherID = request.url!.deletingLastPathComponent().lastPathComponent
                let i = try XCTUnwrap(server.firstIndex { $0["id"] as? String == cipherID })
                server[i]["deletedDate"] = request.url!.path.hasSuffix("/delete") ? "2026-10-13T00:00:00Z" : NSNull()
                server[i]["revisionDate"] = "2026-10-13T00:00:00Z"
                afterWrite?()
                if lostReply { throw URLError(.networkConnectionLost) }
                return (200, Data())
            }
            var saved = try XCTUnwrap(JSONSerialization.jsonObject(with: OfflineProtocol.body(request)) as? [String: Any])
            saved["id"] = request.httpMethod == "PUT" ? id : UUID().uuidString
            saved["revisionDate"] = "2026-10-12T02:00:00Z"
            server.removeAll { $0["id"] as? String == saved["id"] as? String }; server.append(saved)
            afterWrite?()
            if failAfterWrite { failCache = true }
            if lockDuringWrite { vault.lock() }
            if lostReply { throw URLError(.networkConnectionLost) }
            return (200, try data(saved))
        }
    }

    override func tearDown() async throws {
        vault?.lock(); OfflineProtocol.handler = nil
        try FileManager.default.removeItem(at: directory)
        sdk = nil; vault = nil
    }

    func enqueue(existing: Bool = true) async throws {
        let result = await vault.saveLogin(draft, itemID: existing ? itemID : nil, revision: existing ? revision : nil)
        XCTAssertTrue(result, vault.error ?? "")
        XCTAssertEqual(writes, 0); XCTAssertEqual(vault.pendingItems.count, 1)
    }

    func folderFixture(two: Bool = true, trashed: Bool = false) async throws -> VaultFolder {
        if two { _ = try await tagManagementFixture() }
        let id = "00000000-0000-0000-0000-000000000080"
        let encrypted = try sdk.vault().folders().encrypt(folder: FolderView(id: id, name: "Public project", revisionDate: .now))
        serverFolders = [["id": id, "name": encrypted.name]]
        for i in server.indices { server[i]["folderId"] = id }
        if trashed { server[server.count - 1]["deletedDate"] = revision }
        disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        return try XCTUnwrap(vault.folders.first)
    }

    func corruptMember(_ job: PendingFolderDeletion,
                               _ state: PendingFolderDeletion.FolderMemberState) -> PendingFolderDeletion {
        var members = job.members
        members[0].state = state
        return .init(id: job.id, folderID: job.folderID, encryptedName: job.encryptedName, destination: job.destination,
                     members: members, memberCount: members.count, editVersion: job.editVersion)
    }

    func tagManagementFixture() async throws -> Set<String> {
        var second = draft; second.name = "Second public login"
        let payload = try await LoginDraft.payload(raw: nil, draft: second, client: sdk)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        object["id"] = "00000000-0000-0000-0000-000000000072"; object["revisionDate"] = revision
        server.append(object); disk = try cache(server)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        return Set(vault.items.map(\.id))
    }

    func makeConflict() async throws -> VaultConflict {
        try await enqueue()
        var remote = draft; remote.password = "public-server-password"; remote.notes = "Public server note"
        remote.username = "server@example.com"
        let updated = try await LoginDraft.payload(raw: data(server[0]), draft: remote, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: updated) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        return try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
    }

    func choices(_ review: VaultConflict, side: VaultConflict.Side = .server) -> [VaultConflict.Field: VaultConflict.Side] {
        Dictionary(uniqueKeysWithValues: review.differences.map { ($0, side) })
    }

    func databasePayload() async throws -> Data {
        var note = RecordDraft(kind: .secureNote)
        note.name = "Public database"
        note.database = DatabaseConnection(driver: "mysql", host: "db.example.org", port: 3306,
            database: "public", username: "reader", password: "example", tls: "required")
        return try await RecordDraft.payload(raw: nil, draft: note, client: sdk)
    }

    func useRecord(_ kind: RecordKind) async throws -> RecordDraft {
        var record = RecordDraft(kind: kind); record.name = "Public \(kind.title)"; record.notes = "Original public notes"
        for field in record.fields { record.values[field.id] = "original-\(field.id)" }
        try await usePayload(RecordDraft.payload(raw: nil, draft: record, client: sdk))
        return record
    }

    func usePayload(_ payload: Data) async throws {
        vault.lock(); online = false; writes = 0; lostReply = false
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        object["id"] = itemID; object["revisionDate"] = revision
        object["opaqueFutureCiphertext"] = object["notes"]
        for container in ["card", "identity", "sshKey"] {
            if var fields = object[container] as? [String: Any] {
                fields["futureEncryptedField"] = object["name"]; object[container] = fields
            }
        }
        server = [object]; disk = try cache(server)
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
    }

    func makeSSHConflict() async throws -> (VaultConflict, SshKeyView, SshKeyView) {
        let original = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let initial = SSHKeyDraft(name: "Public SSH fixture", notes: "Original public notes", replacement: original)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: initial, client: sdk))
        let local = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let remote = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let saved = await vault.saveSSHKey(SSHKeyDraft(name: initial.name, notes: "Local notes", replacement: local), itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        XCTAssertEqual(vault.displayItems.first?.sshFingerprint, local.fingerprint)
        XCTAssertEqual(vault.items.first?.sshFingerprint, original.fingerprint)
        var loadedKeys: [VaultSSHKeyMaterial] = []
        vault.sshKeysLoaded = { loadedKeys = $0 }
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let edited = await vault.savePendingSSHKey(SSHKeyDraft(name: initial.name, notes: "Second local notes"), pending: pending)
        XCTAssertTrue(edited, vault.error ?? ""); XCTAssertTrue(loadedKeys.isEmpty)
        let stale = await vault.savePendingSSHKey(initial, pending: pending)
        XCTAssertFalse(stale); XCTAssertEqual(try store.load()?.changes.count, 1)
        vault.error = nil
        let changed = try await SSHKeyDraft.payload(raw: data(server[0]), draft: SSHKeyDraft(name: initial.name, notes: "Server notes", replacement: remote), client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: changed) as? [String: Any]); server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        XCTAssertEqual(loadedKeys.first?.privateKey, remote.privateKey)
        return (try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first)), local, remote)
    }

    /// Write untrusted wire fixtures directly. Only the app uses the production admission path.
    func seed(_ queue: VaultPendingChanges) throws {
        if try FileManager.default.fileExists(atPath: store.root.path) { try FileManager.default.removeItem(at: store.root) }
        try store.create(store.root)
        try store.create(store.ops)
        try JSONEncoder().encode(queue.account).write(to: store.root.appendingPathComponent("account.json"))
        let operations = queue.changes.map(PendingOperation.draft) + queue.folderDeletions.map(PendingOperation.deleteFolder)
        for (index, operation) in operations.enumerated() {
            let record = VaultPendingStore.Record(order: index, encryptedKey: queue.account.encryptedKey, operation: operation)
            try JSONEncoder().encode(record).write(to: store.url(operation.id))
        }
    }

    func operationBytes() throws -> Data {
        try FileManager.default.contentsOfDirectory(at: store.ops, includingPropertiesForKeys: nil)
            .sorted { $0.path < $1.path }.reduce(into: Data()) { $0.append(try Data(contentsOf: $1)) }
    }

    func legacyFile(_ drafts: [Any], jobs: [Any] = [], version: Int = 2) throws {
        try store.clearIfEmpty()
        try data(["version": version, "accountID": serverAccountID, "server": disk.server, "encryptedKey": disk.encryptedKey,
                  "changes": drafts, "folderDeletions": jobs]).write(to: pendingURL)
    }

    func oldDraft(_ payload: Data, id: UUID = UUID()) -> [String: Any] {
        ["id": id.uuidString, "editVersion": UUID().uuidString, "state": "queued", "payload": payload.base64EncodedString()]
    }

    // The 9acb666 editors always composed properties, even if untouched.
    // Keep that exact two-step encryption instead of injecting a timestamp.
    func olderEditorPayload(_ type: UInt8, edited: Bool) async throws -> Data {
        var login = draft
        var record = RecordDraft(kind: RecordKind(rawValue: type) ?? .secureNote)
        record.name = "Public record"; record.notes = "Public notes"
        if let field = record.fields.first { record.values[field.id] = "Public fixture" }
        var ssh = SSHKeyDraft(name: "Public key", replacement: try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519))
        func compose(_ base: Data?, properties: EntryProperties?) async throws -> Data {
            switch type {
            case 1:
                login.properties = properties
                return try await LoginDraft.payload(raw: base, draft: login, client: sdk)
            case 5:
                ssh.properties = properties
                return try await SSHKeyDraft.payload(raw: base, draft: ssh, client: sdk)
            default:
                record.properties = properties
                return try await RecordDraft.payload(raw: base, draft: record, client: sdk)
            }
        }
        let current = try await compose(nil, properties: EntryProperties())
        let clean = try XCTUnwrap(JSONSerialization.jsonObject(with: current) as? [String: Any])
        XCTAssertNil(clean["lastKnownRevisionDate"])
        let base = try await compose(nil, properties: nil)
        let old = try await EntryProperties.payload(raw: base, draft: EntryProperties(), client: sdk)
        guard edited else { return old }
        let item = try await VaultReader.pendingItem(old, client: sdk)
        var properties = EntryProperties(item: item)
        properties.favorite = true
        properties.fields = [CustomFieldDraft(name: "Fixture", value: "private field", type: .hidden)]
        try properties.setTags(["Public"])
        login.password = "another public password"
        record.notes = "Edited offline"; ssh.notes = "Edited offline"; ssh.replacement = nil
        let changed = try await compose(old, properties: properties)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: changed) as? [String: Any])
        object["futureEncryptedField"] = object["name"]
        return try data(object)
    }

    func changeMasterPassword() async throws {
        let update = try await sdk.crypto().makeUpdatePassword(newPassword: "public-new-master-password")
        disk = try cache(server, key: update.newKey)
        vault.lock(); vault = session(); await vault.unlock(password: "public-new-master-password")
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
    }
}

final class OfflineProtocol: URLProtocol, @unchecked Sendable {
    @MainActor static var handler: ((URLRequest) throws -> (Int, Data))?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reference = FixtureProtocolReference(value: self)
        Task { @MainActor in reference.value.respond() }
    }
    @MainActor private func respond() {
            do {
                let (status, data) = try OfflineProtocol.handler!(request)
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
