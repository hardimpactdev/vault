import XCTest
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault

final class DuplicateTests: XCTestCase {
    private static let sourceID = "00000000-0000-0000-0000-000000000081"
    private static let copyID = "00000000-0000-0000-0000-000000000082"
    private static let revision = "2026-10-12T00:00:00Z"
    private static func sdk() async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(
                password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf,
                    masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        return client
    }
    private static func fixture(_ client: Client) async throws -> [String: Any] {
        let passkey = Fido2CredentialView(credentialId: "a36f3d35-5dae-4d07-8b24-f89e11082090",
            keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256", keyValue: PUBLIC_PASSKEY_TEST_KEY,
            rpId: "example.com", userHandle: "YWJjZA", userName: "public-fixture", counter: "0",
            rpName: "Example", userDisplayName: nil, discoverable: "true", creationDate: .now)
        let view = CipherView(id: Self.sourceID, organizationId: nil, folderId: nil, collectionIds: [], key: nil,
            name: "Public duplicate fixture", notes: "Public note", type: .login,
            login: LoginView(username: "public@example.com", password: "public-password", passwordRevisionDate: .now,
                uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)],
                totp: "JBSWY3DPEHPK3PXP", autofillOnPageLoad: true, fido2Credentials: [passkey]),
            identity: nil, card: nil, secureNote: nil, sshKey: nil, bankAccount: nil, driversLicense: nil, passport: nil,
            favorite: true, reprompt: .none, organizationUseTotp: false, edit: true, permissions: nil,
            viewPassword: true, localData: nil, attachments: nil, attachmentDecryptionFailures: nil,
            fields: [FieldView(name: "API token", value: "public-hidden-field", type: .hidden, linkedId: nil)],
            passwordHistory: [PasswordHistoryView(password: "public-old-password", lastUsedDate: .now)],
            creationDate: .now, deletedDate: nil, revisionDate: .now, archivedDate: nil, partial: false)
        let encrypted = try await client.vault().ciphers().encrypt(cipherView: view).cipher
        let login = try XCTUnwrap(encrypted.login)
        let entries: [[String: Any]] = (login.fido2Credentials ?? []).map {
            ["credentialId": $0.credentialId, "keyType": $0.keyType, "keyAlgorithm": $0.keyAlgorithm,
             "keyCurve": $0.keyCurve, "keyValue": $0.keyValue, "rpId": $0.rpId,
             "userHandle": $0.userHandle ?? NSNull() as Any, "userName": $0.userName ?? NSNull() as Any,
             "counter": $0.counter, "rpName": $0.rpName ?? NSNull() as Any,
             "userDisplayName": $0.userDisplayName ?? NSNull() as Any,
             "discoverable": $0.discoverable, "creationDate": $0.creationDate.ISO8601Format()]
        }
        return ["id": Self.sourceID, "revisionDate": Self.revision, "creationDate": Self.revision,
            "key": encrypted.key!, "name": encrypted.name!, "notes": encrypted.notes!, "type": 1,
            "folderId": "00000000-0000-0000-0000-000000000080", "favorite": true, "reprompt": 0,
            "login": ["username": login.username!, "password": login.password!, "totp": login.totp!,
                "autofillOnPageLoad": true, "passwordRevisionDate": Self.revision,
                "uris": login.uris!.map { ["uri": $0.uri!, "match": 1, "uriChecksum": $0.uriChecksum ?? NSNull() as Any] },
                "fido2Credentials": entries],
            "fields": encrypted.fields!.map { ["name": $0.name!, "value": $0.value!, "type": $0.type.rawValue] },
            "passwordHistory": encrypted.passwordHistory!.map { ["password": $0.password, "lastUsedDate": $0.lastUsedDate.ISO8601Format()] },
            "futureEncryptedField": encrypted.notes!]
    }
    private static func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
    private static func cache(_ objects: [[String: Any]]) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try Self.data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": objects]), syncedAt: .now)
    }
    private static func serverCopy(_ payload: Data) throws -> [String: Any] {
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        object["id"] = Self.copyID; object["revisionDate"] = Self.revision
        return object
    }
    func testKeyedLoginRejectsSoleOrConflictingLegacyWebsite() async throws {
        let client = try await Self.sdk()
        var source = try await Self.fixture(client)
        var login = source["login"] as! [String: Any]
        let first = (login["uris"] as! [[String: Any]])[0]["uri"]!
        let draft = LoginDraft(name: "Public edit", websites: "https://example.com")
        login["uri"] = first
        source["login"] = login
        let payload = try await LoginDraft.payload(raw: Self.data(source), draft: draft, client: client)
        let edited = try Self.serverCopy(payload)
        XCTAssertNil((edited["login"] as? [String: Any])?["uri"])
        for sole in [false, true] {
            login["uri"] = sole ? first : source["name"]
            if sole { login.removeValue(forKey: "uris") }
            source["login"] = login
            do {
                _ = try await LoginDraft.payload(raw: Self.data(source), draft: draft, client: client)
                XCTFail("A nonredundant website cannot be discarded")
            } catch {}
            XCTAssertThrowsError(try EntryDuplicate.verify(saved: Self.data(source), payload: payload, sourceID: Self.copyID))
        }
    }

    func testPasswordSaveVerifiesOpaqueContentAtEveryLevel() async throws {
        let client = try await Self.sdk()
        var source = try await Self.fixture(client)
        var login = source["login"] as! [String: Any]
        var uris = login["uris"] as! [[String: Any]]
        var fields = source["fields"] as! [[String: Any]]
        login["future"] = source["name"]
        uris[0]["future"] = source["name"]
        fields[0]["future"] = source["name"]
        login["uris"] = uris
        source["login"] = login
        source["fields"] = fields
        let request = PasswordSaveRequest(service: "https://example.com", username: "public@example.com", password: "changed")
        let payload = try await PasswordSave.payload(raw: Self.data(source), request: request, client: client)
        var saved = try Self.serverCopy(payload)
        var changed = saved["login"] as! [String: Any]
        changed["uri"] = uris[0]["uri"]
        saved["login"] = changed
        try await PasswordSave.verify(saved: Self.data(saved), payload: payload, request: request, client: client)
        for level in ["top", "login", "uris", "fields", "alias"] {
            var bad = saved, nested = changed, rows = uris, custom = fields
            switch level {
            case "top": bad.removeValue(forKey: "futureEncryptedField")
            case "login": nested["future"] = "changed"
            case "uris": rows[0].removeValue(forKey: "future")
            case "fields": custom[0]["future"] = "changed"
            default: nested["uri"] = "conflict"
            }
            nested["uris"] = rows
            bad["login"] = nested
            bad["fields"] = custom
            do {
                try await PasswordSave.verify(saved: Self.data(bad), payload: payload, request: request, client: client)
                XCTFail("Unverified content at " + level)
            } catch {}
        }
    }

    func testLoginDraftPreservesSecretsAndOpaqueFieldsWithoutChangingSource() async throws {
        let client = try await Self.sdk(), original = try await Self.fixture(client)
        let raw = try Self.data(original)
        let draft = LoginDraft(name: "New login", username: "new@example.com", password: "public-password",
            notes: "Public note", websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP")
        let payload = try await EntryDuplicate.payload(raw: raw, name: draft.name, notes: draft.notes, login: draft, client: client)
        let copy = try Self.serverCopy(payload)
        let cipher = try EntryDuplicate.verify(saved: Self.data(copy), payload: payload, sourceID: Self.sourceID)
        let view = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue(includeHistory: true))
        XCTAssertEqual(view.name, "New login"); XCTAssertEqual(view.login?.username, "new@example.com")
        XCTAssertEqual(view.login?.password, "public-password"); XCTAssertEqual(view.login?.totp, draft.totp)
        XCTAssertEqual(view.fields?.first?.value, "public-hidden-field")
        XCTAssertEqual(view.passwordHistory?.first?.password, "public-old-password")
        XCTAssertEqual(view.login?.uris?.first?.match, .host)
        for key in ["key", "folderId", "favorite", "fields", "passwordHistory", "futureEncryptedField"] {
            XCTAssertEqual(NSDictionary(dictionary: [key: copy[key]!]), NSDictionary(dictionary: [key: original[key]!]), key)
        }
        let oldLogin = original["login"] as! [String: Any], copiedLogin = copy["login"] as! [String: Any]
        XCTAssertEqual(NSDictionary(dictionary: ["fido": oldLogin["fido2Credentials"]!]), NSDictionary(dictionary: ["fido": copiedLogin["fido2Credentials"]!]))
        let passkeys = try await Passkeys.read(client: client, cache: Self.cache([original, copy]),
            request: PasskeyRequest(rpID: "example.com", clientDataHash: Data(repeating: 1, count: 32), allowedIDs: []))
        XCTAssertEqual(passkeys.count, 2)
        XCTAssertEqual(passkeys.first?.info.credentialId, passkeys.last?.info.credentialId)
        XCTAssertNotEqual(passkeys.first?.info.cipherId, passkeys.last?.info.cipherId)
        XCTAssertNil(copy["lastKnownRevisionDate"]); XCTAssertNil(copy["creationDate"])
        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains("public-password"))
        XCTAssertEqual(try JSONDecoder().decode(EncryptedCipher.self, from: raw).id, Self.sourceID)
        var damaged = copy; damaged.removeValue(forKey: "fields")
        XCTAssertThrowsError(try EntryDuplicate.verify(saved: Self.data(damaged), payload: payload, sourceID: Self.sourceID))
        damaged = copy; damaged["id"] = Self.sourceID
        XCTAssertThrowsError(try EntryDuplicate.verify(saved: Self.data(damaged), payload: payload, sourceID: Self.sourceID))
    }
    func testCustomPropertyChangesKeepPasskeysHistoryAndAttachmentsUsable() async throws {
        let client = try await Self.sdk()
        var original = try await Self.fixture(client)
        let source = try JSONDecoder().decode(EncryptedCipher.self, from: Self.data(original))
        let bytes = Data("Public attachment".utf8)
        let file = try AttachmentUpload.encrypt(bytes: bytes, name: "fixture.txt", cipher: source.sdkValue(), client: client)
        original["attachments"] = [["id": "public-file", "fileName": file.attachment.fileName!, "key": file.attachment.key!, "size": String(file.contents.count)]]
        let cache = try Self.cache([original])
        let read = try await VaultReader.read(client: client, response: cache.response(), scope: .fullVault)
        var properties = EntryProperties(item: try XCTUnwrap(read.items.first))
        properties.fields[0].value = "changed public secret"; properties.favorite = false
        let payload = try await EntryProperties.payload(raw: Self.data(original), draft: properties, client: client)
        let cipher = try EntryProperties.verify(saved: payload, payload: payload)
        let view = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue(includeHistory: true))
        XCTAssertEqual(view.passwordHistory?.first?.password, "public-old-password")
        XCTAssertEqual(try client.vault().attachments().decryptBuffer(cipher: cipher.sdkValue(), attachment: XCTUnwrap(view.attachments?.first), buffer: file.contents), bytes)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        let passkeys = try await Passkeys.read(client: client, cache: Self.cache([object]),
            request: PasskeyRequest(rpID: "example.com", clientDataHash: Data(repeating: 1, count: 32), allowedIDs: []))
        XCTAssertEqual(passkeys.count, 1)
        var login = LoginDraft(name: "Copy", username: "public@example.com", password: "public-password", notes: "Public note", websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP")
        login.properties = properties
        let duplicate = try await EntryDuplicate.payload(raw: Self.data(original), name: login.name, notes: login.notes, login: login, client: client)
        let copied = try EntryDuplicate.verify(saved: Self.data(Self.serverCopy(duplicate)), payload: duplicate, sourceID: Self.sourceID)
        let copyView = try await client.vault().ciphers().decrypt(cipher: copied.sdkValue())
        XCTAssertEqual(copyView.fields?.first?.value, "changed public secret")
    }

    func testGenericCopyPreservesAllTypesAndRejectsRestrictedEntries() async throws {
        let client = try await Self.sdk(), initial = try await Self.fixture(client)
        for type in 1...5 {
            var original = initial; original["type"] = type
            if type != 1 { original.removeValue(forKey: "login") }
            switch type {
            case 2: original["secureNote"] = ["type": 0]
            case 3: original["card"] = ["number": initial["name"]!, "code": initial["notes"]!]
            case 4: original["identity"] = ["email": initial["name"]!, "address1": initial["notes"]!]
            case 5: original["sshKey"] = ["privateKey": initial["name"]!, "publicKey": initial["notes"]!, "keyFingerprint": initial["notes"]!]
            default: break
            }
            let payload = try await EntryDuplicate.payload(raw: Self.data(original), name: "Copy", notes: "Changed note", login: nil, client: client)
            let copy = try Self.serverCopy(payload)
            let cipher = try EntryDuplicate.verify(saved: Self.data(copy), payload: payload, sourceID: Self.sourceID)
            let view = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
            XCTAssertEqual(view.name, "Copy"); XCTAssertEqual(view.notes, "Changed note")
            for key in ["login", "secureNote", "card", "identity", "sshKey", "fields", "passwordHistory"] where original[key] != nil {
                XCTAssertEqual(NSDictionary(dictionary: [key: original[key]!]), NSDictionary(dictionary: [key: copy[key]!]))
            }
        }
        for flag in ["edit", "viewPassword", "deletedDate", "archivedDate", "partialData"] {
            var denied = initial
            denied[flag] = flag.hasSuffix("Date") ? Self.revision : flag == "partialData" ? ["restricted": true] : false
            do { _ = try await EntryDuplicate.payload(raw: Self.data(denied), name: "Copy", notes: nil, login: nil, client: client); XCTFail(flag) }
            catch { }
        }
    }

    @MainActor func testSessionCopyWithIndependentAttachmentAndEncryptedCache() async throws {
        let client = try await Self.sdk()
        var original = try await Self.fixture(client)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: Self.data(original))
        let plain = Data("Public attachment fixture".utf8)
        let file = try AttachmentUpload.encrypt(bytes: plain, name: "public-fixture.txt", cipher: cipher.sdkValue(), client: client)
        original["attachments"] = [["id": "oldfile", "fileName": file.attachment.fileName!, "key": file.attachment.key!, "size": String(file.contents.count)]]
        let frozen = try Self.data(original)
        for mode in ["success", "upload-failure"] {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory); DuplicateProtocol.handler = nil }
        let recovery = VaultWriteRecovery(directory: directory)
        var persisted: EncryptedVault?, created: [String: Any] = [:], writes: [String] = []
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [DuplicateProtocol.self]) }, loadCache: { nil },
            persistCache: { persisted = $0 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        DuplicateProtocol.handler = { request in
            let path = request.url!.path
            if path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if path.hasPrefix("/files/") { XCTAssertNil(request.value(forHTTPHeaderField: "Authorization")); return (200, file.contents) }
            if request.httpMethod == "POST" { writes.append(path) }
            if path == "/api/ciphers/create" {
                let body = try JSONSerialization.jsonObject(with: DuplicateProtocol.body(request)) as! [String: Any]
                var copy = body["cipher"] as! [String: Any]
                XCTAssertNil(copy["id"]); XCTAssertNil(copy["attachments"])
                var login = copy["login"] as! [String: Any]
                login["uri"] = (login["uris"] as! [[String: Any]])[0]["uri"]
                copy["login"] = login
                copy["id"] = Self.copyID; copy["revisionDate"] = Self.revision; created = copy
                return (200, try Self.data(copy))
            }
            if path.hasSuffix("/attachment/v2") {
                XCTAssertTrue(path.contains(Self.copyID))
                let body = try JSONSerialization.jsonObject(with: DuplicateProtocol.body(request)) as! [String: Any]
                created["attachments"] = [["id": "newfile", "fileName": body["fileName"]!, "key": body["key"]!, "size": String(body["fileSize"] as! Int)]]
                return (200, try Self.data(["attachmentId": "newfile", "fileUploadType": 0,
                    "url": "/ciphers/\(Self.copyID)/attachment/newfile", "cipherResponse": created]))
            }
            if path.contains("/attachment/") {
                let id = path.hasSuffix("oldfile") ? "oldfile" : "newfile"
                if request.httpMethod == "POST" {
                    XCTAssertTrue(path.contains(Self.copyID))
                    XCTAssertNotNil(try DuplicateProtocol.body(request).range(of: file.contents))
                    return (mode == "upload-failure" ? 503 : 200, Data())
                }
                return (200, try Self.data(["id": id, "url": "https://offline.invalid/files/\(id)"]))
            }
            return (200, path.contains(Self.copyID) ? try Self.data(created) : frozen)
        }
        let id = await vault.duplicateEntry(itemID: Self.sourceID, revision: Self.revision, name: "Public copy", notes: "Public note")
        if mode == "upload-failure" {
            XCTAssertNil(id); XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(recovery.required)
            XCTAssertNil(persisted)
            XCTAssertTrue(vault.error?.contains("incomplete or unverified") == true)
            XCTAssertEqual(writes.filter { $0 == "/api/ciphers/create" }.count, 1)
            let retry = await vault.duplicateEntry(itemID: Self.sourceID, revision: Self.revision, name: "Copy", notes: nil)
            XCTAssertNil(retry); XCTAssertEqual(writes.filter { $0 == "/api/ciphers/create" }.count, 1)
            continue
        }
        XCTAssertEqual(id, Self.copyID, vault.error ?? "")
        XCTAssertEqual(vault.items.count, 2); XCTAssertFalse(recovery.required)
        XCTAssertEqual(writes, ["/api/ciphers/create", "/api/ciphers/\(Self.copyID)/attachment/v2", "/api/ciphers/\(Self.copyID)/attachment/newfile"])
        let saved = try XCTUnwrap(persisted)
        XCTAssertFalse(String(decoding: saved.sync, as: UTF8.self).contains("public-password"))
        let copiedCipher = try XCTUnwrap(saved.response().ciphers.first { $0.id == Self.copyID })
        let view = try await client.vault().ciphers().decrypt(cipher: copiedCipher.sdkValue())
        XCTAssertEqual(view.attachments?.first?.id, "newfile")
        XCTAssertEqual(try client.vault().attachments().decryptBuffer(cipher: copiedCipher.sdkValue(), attachment: view.attachments!.first!, buffer: file.contents), plain)
        let root = try JSONSerialization.jsonObject(with: saved.sync) as! [String: Any]
        let source = (root["ciphers"] as! [[String: Any]]).first { $0["id"] as? String == Self.sourceID }!
        XCTAssertEqual(NSDictionary(dictionary: source), NSDictionary(dictionary: original))
        }
    }

    @MainActor func testPermissionsStaleDraftRepromptAndUncertainCreateCannotRetry() async throws {
        let client = try await Self.sdk(), initial = try await Self.fixture(client)
        for mode in ["stale", "permission", "hidden", "reprompt", "connection", "cache", "wrong-id"] {
            var original = initial
            if mode == "reprompt" { original["reprompt"] = 1 }
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory); DuplicateProtocol.handler = nil }
            let recovery = VaultWriteRecovery(directory: directory)
            let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
                apiFactory: { try VaultAPI(server: $0, protocolClasses: [DuplicateProtocol.self]) }, loadCache: { nil },
                persistCache: { _ in if mode == "cache" { throw VaultError.message("Public cache failure") } }, refreshToken: { "public-refresh" }, localPreferences: nil)
            vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD)
            var writes = 0
            DuplicateProtocol.handler = { request in
                if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                if request.url?.path == "/api/ciphers/create" {
                    writes += 1
                    if mode == "connection" { return (503, Data()) }
                    let body = try JSONSerialization.jsonObject(with: DuplicateProtocol.body(request)) as! [String: Any]
                    var copy = body["cipher"] as! [String: Any]
                    copy["id"] = mode == "wrong-id" ? Self.sourceID : Self.copyID; copy["revisionDate"] = Self.revision
                    return (200, try Self.data(copy))
                }
                var fresh = original
                if mode == "stale" { fresh["revisionDate"] = "2026-10-12T02:00:00Z" }
                if mode == "permission" { fresh["edit"] = false }
                if mode == "hidden" { fresh["viewPassword"] = false }
                return (200, try Self.data(fresh))
            }
            let copied = await vault.duplicateEntry(itemID: Self.sourceID, revision: Self.revision, name: "Copy", notes: "Public note")
            XCTAssertNil(copied, mode)
            let attempted = ["connection", "cache", "wrong-id"].contains(mode)
            XCTAssertEqual(writes, attempted ? 1 : 0, mode); XCTAssertEqual(recovery.required, attempted, mode)
            if attempted {
                XCTAssertFalse(vault.isUnlocked, mode)
                let again = await vault.duplicateEntry(itemID: Self.sourceID, revision: Self.revision, name: "Copy", notes: "Public note")
                XCTAssertNil(again); XCTAssertEqual(writes, 1)
            }
            vault.lock()
        }
    }

    func testLegacyCipherCopiesUnchangedWithoutMigratingItsKey() async throws {
        let client = try await Self.sdk()
        let name = try client.vault().folders().encrypt(folder: FolderView(id: nil, name: "Legacy public note", revisionDate: .now)).name
        let original: [String: Any] = ["id": Self.sourceID, "type": 2, "name": name,
            "secureNote": ["type": 0], "revisionDate": Self.revision]
        let payload = try await EntryDuplicate.payload(raw: Self.data(original), name: "Legacy public note", notes: nil, login: nil, client: client)
        let cipher = try EntryDuplicate.verify(saved: Self.data(Self.serverCopy(payload)), payload: payload, sourceID: Self.sourceID)
        XCTAssertNil(cipher.key); XCTAssertEqual(cipher.name, name)
        let opened = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        XCTAssertEqual(opened.name, "Legacy public note")
        do {
            _ = try await EntryDuplicate.payload(raw: Self.data(original), name: "Changed", notes: nil, login: nil, client: client)
            XCTFail("Must not mix legacy ciphertext with a new item key")
        } catch { }
    }

    @MainActor func testDuplicateDraftLayout() async throws {
        let client = try await Self.sdk(), original = try await Self.fixture(client)
        let vault = isolatedVaultSession()
        vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        let item = try XCTUnwrap(vault.items.first)
        let view = DuplicateEntryEditor(vault: vault, item: item) { _ in }.environment(\.scenePhase, .active)
        #if os(macOS)
        let host = NSHostingView(rootView: view.unredacted()); host.frame = NSRect(x: 0, y: 0, width: 580, height: 720)
        let window = NSWindow(contentRect: host.frame, styleMask: [.titled], backing: .buffered, defer: false)
        window.contentView = host; window.orderFront(nil)
        try await Task.sleep(for: .milliseconds(200)); host.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds)); host.cacheDisplay(in: host.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: view.unredacted())
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds
        try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Duplicate draft public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }
}

private final class DuplicateProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (Int, Data))?
    static func body(_ request: URLRequest) throws -> Data {
        if let data = request.httpBody { return data }
        let stream = try XCTUnwrap(request.httpBodyStream); stream.open(); defer { stream.close() }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count < 0 { throw stream.streamError ?? URLError(.cannotDecodeContentData) }
            if count == 0 { break }
            data.append(contentsOf: buffer.prefix(count))
        }
        return data
    }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        do {
            let (status, data) = try Self.handler?(request) ?? (500, Data())
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
