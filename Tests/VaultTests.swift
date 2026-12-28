import XCTest
import SwiftUI
import AuthenticationServices
import BitwardenSdk
@testable import Vault
@testable import VaultCore

final class VaultTests: XCTestCase {
    @MainActor func testPasswordHealthLayoutWithPublicFixture() async throws {
        let vault = isolatedVaultSession()
        vault.isUnlocked = true
        vault.items = ["Personal mail", "Example forum", "Work account"].enumerated().map { index, name in
            VaultItem(id: String(index), name: name, username: "public@example.com", password: index == 2 ? "123456" : "password",
                notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
        }
        await vault.refreshPasswordHealth()
        let host = UIHostingController(rootView: NavigationStack { HealthPage(vault: vault, nav: VaultNavigation()) }.unredacted())
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = host
        window.makeKeyAndVisible()
        defer { window.isHidden = true; vault.lock() }
        host.view.frame = window.bounds
        try await settleLayout(host.view)
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        attachment.name = "Password health public fixture"; attachment.lifetime = .keepAlways
        add(attachment)
        XCTAssertEqual(vault.passwordHealth?.findings.count, 3)
    }

    @MainActor func testIPadSplitLayoutWithPublicFixture() throws {
        guard UIDevice.current.userInterfaceIdiom == .pad else { return }
        let vault = isolatedVaultSession()
        vault.items = [VaultItem(id: "public-demo", name: "Example account", username: "demo@example.com",
            password: "public-fixture-password", notes: "Public preview data", uris: [], requiresMasterPassword: false, isLogin: true)]
        vault.isUnlocked = true
        let host = UIHostingController(rootView: ContentView(vault: vault, selection: "public-demo").environment(\.scenePhase, .active).environment(\.horizontalSizeClass, .regular).unredacted())
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 1366, height: 1024)
        window.rootViewController = host
        window.makeKeyAndVisible()
        host.view.frame = window.bounds
        host.view.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let renderer = UIGraphicsImageRenderer(bounds: window.bounds)
        let image = renderer.image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image)
        attachment.name = "iPad public fixture landscape"; attachment.lifetime = .keepAlways
        add(attachment)
        window.isHidden = true
    }

    /// Only the Mac remembers the last account. VaultCoreTests runs on macOS and cannot check this branch.
    @MainActor func testCachedAccountIsNotRememberedInPreferences() async throws {
        let name = "vault-account-" + UUID().uuidString
        let preferences = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { preferences.removePersistentDomain(forName: name) }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8), syncedAt: .now)
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
            recovery: VaultWriteRecovery(directory: directory), loadCache: { cache }, persistCache: { _ in },
            refreshToken: { nil }, localPreferences: nil)
        let unlocked = await vault.unlockFixture()
        XCTAssertTrue(unlocked, vault.error ?? "")
        XCTAssertNil(preferences.string(forKey: "vault.server"))
        XCTAssertNil(preferences.string(forKey: "vault.email"))
        vault.lock()
    }

    func testExactHostGroupPrecedesRelatedLastUsedAccount() {
        func item(_ id: String, _ url: String, _ match: UriMatchType? = nil) -> VaultItem {
            VaultItem(id: id, name: id, username: "public-user", password: "public-password", notes: nil,
                uris: [LoginUriView(uri: url, match: match, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        }
        let groups = LoginMatchGroups(items: [item("forge", "https://forge.laravel.com/sign-in"),
            item("second", "https://id.laravel.com"), item("first", "https://id.laravel.com"),
            item("restricted", "https://forge.laravel.com", .host), item("other", "https://example.org")],
            services: ["https://id.laravel.com/password?state=public-fixture"], preferredID: "forge")
        XCTAssertEqual(groups.exact.map(\.id), ["first", "second"])
        XCTAssertEqual(groups.related.map(\.id), ["forge"])
        let preferred = LoginMatchGroups(items: groups.exact, services: ["id.laravel.com"], preferredID: "second")
        XCTAssertEqual(preferred.exact.map(\.id), ["second", "first"])
        XCTAssertEqual(WebsiteLoginPreference.host("https://id.laravel.com/password?state=public-fixture"), "id.laravel.com")
        XCTAssertNotEqual(WebsiteLoginPreference.host("https://forge.laravel.com/sign-in"), "id.laravel.com")
        XCTAssertNil(WebsiteLoginPreference.host("https://user:secret@example.com"))
    }

    func testRecentPasswordSelectionExpiresAndCanBeConsumed() throws {
        let name = "test-recent-selection-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let now = Date(timeIntervalSince1970: 1000)
        let id = UUID().uuidString
        RecentPasswordSelection.remember(id, services: ["https://example.com"], defaults: defaults, now: now)
        XCTAssertEqual(RecentPasswordSelection.read(services: ["https://example.com"], defaults: defaults, now: now.addingTimeInterval(299)), id.lowercased())
        XCTAssertNil(RecentPasswordSelection.read(services: ["https://example.com"], defaults: defaults, now: now.addingTimeInterval(300)))
        RecentPasswordSelection.remember(id, services: ["https://example.com"], defaults: defaults, now: now)
        XCTAssertNil(RecentPasswordSelection.read(services: ["https://example.com"], defaults: defaults, now: now.addingTimeInterval(-1)))
        RecentPasswordSelection.remember(id, services: ["https://example.com"], defaults: defaults, now: now)
        RecentPasswordSelection.clear(defaults: defaults)
        XCTAssertNil(RecentPasswordSelection.read(services: ["https://example.com"], defaults: defaults, now: now))
    }

    func testCameraApprovalWaitsForActiveAppAndCancelsOnExit() {
        var presentation = CameraScanPresentation()
        presentation.permissionGranted()
        XCTAssertFalse(presentation.takeIfReady(active: false, unlocked: true))
        XCTAssertTrue(presentation.pending)
        XCTAssertTrue(presentation.takeIfReady(active: true, unlocked: true))
        XCTAssertFalse(presentation.takeIfReady(active: true, unlocked: true))
        presentation.permissionGranted()
        presentation.cancel()
        XCTAssertFalse(presentation.takeIfReady(active: true, unlocked: true))
        presentation.permissionGranted()
        XCTAssertFalse(presentation.takeIfReady(active: true, unlocked: false))
        presentation.cancel()
        XCTAssertFalse(presentation.pending)
    }

    /// Setup for tests about something else: the precomputed key, with the app's cipher checks on.
    private static func client(key: String = TEST_USER_KEY) async throws -> Client {
        try await fixtureClient(userKey: key, strict: true)
    }

    /// Real PBKDF2 at 100,000 iterations, for tests about the password itself.
    private static func passwordClient(_ password: String = TEST_PASSWORD) async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY),
            method: .masterPasswordUnlock(password: password, masterPasswordUnlock:
                MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)),
            upgradeToken: nil))
        return client
    }

    private static func passkeyCache(client: Client, counter: String = "0", discoverable: String = "true") async throws -> EncryptedVault {
        let passkey = Fido2CredentialView(credentialId: "a36f3d35-5dae-4d07-8b24-f89e11082090",
            keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256", keyValue: PUBLIC_PASSKEY_TEST_KEY,
            rpId: "example.com", userHandle: "YWJjZA", userName: "public-fixture", counter: counter,
            rpName: "Example", userDisplayName: nil, discoverable: discoverable, creationDate: Date())
        let view = CipherView(id: "00000000-0000-0000-0000-000000000002", organizationId: nil,
            folderId: nil, collectionIds: [], key: nil, name: "Public passkey fixture", notes: nil,
            type: .login, login: LoginView(username: "public-fixture", password: nil, passwordRevisionDate: nil,
                uris: [], totp: nil, autofillOnPageLoad: nil, fido2Credentials: [passkey]), identity: nil,
            card: nil, secureNote: nil, sshKey: nil, bankAccount: nil, driversLicense: nil, passport: nil,
            favorite: false, reprompt: .none, organizationUseTotp: false, edit: false, permissions: nil,
            viewPassword: true, localData: nil, attachments: nil, attachmentDecryptionFailures: nil,
            fields: nil, passwordHistory: nil, creationDate: Date(), deletedDate: nil,
            revisionDate: Date(), archivedDate: nil, partial: false)
        let encrypted = try await client.vault().ciphers().encrypt(cipherView: view).cipher
        let credentials = try XCTUnwrap(encrypted.login?.fido2Credentials)
        let entries: [[String: Any]] = credentials.map {
            ["credentialId": $0.credentialId, "keyType": $0.keyType, "keyAlgorithm": $0.keyAlgorithm,
             "keyCurve": $0.keyCurve, "keyValue": $0.keyValue, "rpId": $0.rpId,
             "userHandle": $0.userHandle ?? NSNull() as Any, "userName": $0.userName ?? NSNull() as Any,
             "counter": $0.counter, "rpName": $0.rpName ?? NSNull() as Any,
             "userDisplayName": $0.userDisplayName ?? NSNull() as Any,
             "discoverable": $0.discoverable, "creationDate": $0.creationDate.ISO8601Format()]
        }
        let object: [String: Any] = ["id": view.id!, "name": encrypted.name as Any,
            "key": encrypted.key as Any, "type": 1, "revisionDate": Date().ISO8601Format(),
            "login": ["username": encrypted.login?.username as Any, "fido2Credentials": entries]]
        let sync = try JSONSerialization.data(withJSONObject: [
            "profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object]])
        XCTAssertFalse(String(decoding: sync, as: UTF8.self).contains(PUBLIC_PASSKEY_TEST_KEY))
        return EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: sync, syncedAt: Date())
    }

    @MainActor func testPasskeyCreationRoundTripAndGuards() async throws {
        let sdk = try await Self.client()
        let request = PasskeyRegistrationRequest(rpID: "example.com", userName: "public-creation-fixture",
            userHandle: Data("new-account".utf8), clientDataHash: Data(repeating: 2, count: 32),
            algorithms: [-7], excludedIDs: [])
        let prepared = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { true })
        try await PasskeyRegistration.verify(raw: prepared.payload, client: sdk, request: request,
            credentialID: prepared.result.credentialId, expectedPayload: prepared.payload)
        XCTAssertFalse(prepared.result.attestationObject.isEmpty)
        XCTAssertFalse(prepared.result.credentialId.isEmpty)
        XCTAssertFalse(String(decoding: prepared.payload, as: UTF8.self).contains(request.userName))
        let object = try JSONSerialization.jsonObject(with: prepared.payload)
        let source = try await Self.passkeyCache(client: sdk)
        let cache = EncryptedVault(version: source.version, server: source.server, email: source.email,
            kdf: source.kdf, encryptedKey: source.encryptedKey, encryptedPrivateKey: source.encryptedPrivateKey,
            sync: try JSONSerialization.data(withJSONObject: ["ciphers": [object]]), syncedAt: Date())
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [prepared.result.credentialId])
        let candidates = try await Passkeys.read(client: sdk, cache: cache, request: assertion)
        let selected = try XCTUnwrap(candidates.first)
        let signed = try await Passkeys.assert(client: sdk, selected: selected, request: assertion, stillAuthorized: { true })
        XCTAssertEqual(signed.credentialId, prepared.result.credentialId)
        XCTAssertEqual(signed.userHandle, request.userHandle)
        XCTAssertFalse(signed.signature.isEmpty)
        if let key = selected.cipher.login?.fido2Credentials?.first?.keyValue {
            XCTAssertFalse(String(decoding: prepared.payload, as: UTF8.self).contains(key))
        } else { XCTFail("SDK must generate the credential key") }
        do {
            try await PasskeyRegistration.verify(raw: prepared.payload, client: sdk, request: request, credentialID: Data([1]))
            XCTFail("Reject an unexpected saved credential")
        } catch {}
        for blocked in [PasskeyRegistrationRequest(rpID: request.rpID, userName: "other", userHandle: Data("other".utf8),
                clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [prepared.result.credentialId])] {
            do {
                _ = try await PasskeyRegistration.prepare(client: sdk, request: blocked, existing: candidates, authorized: { true })
                XCTFail("Reject excluded credentials")
            } catch {}
        }
        do {
            _ = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { false })
            XCTFail("Do not create while locked")
        } catch {}
        actor Probe {
            var calls = 0
            func check() -> Bool { calls += 1; return calls == 1 }
        }
        let probe = Probe()
        do {
            _ = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { await probe.check() })
            XCTFail("Do not create after authorization is revoked")
        } catch {}
        for invalid in [
            PasskeyRegistrationRequest(rpID: request.rpID, userName: "test", userHandle: Data(),
                clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: []),
            PasskeyRegistrationRequest(rpID: request.rpID, userName: "test", userHandle: request.userHandle,
                clientDataHash: request.clientDataHash, algorithms: [-257], excludedIDs: [])] {
            XCTAssertThrowsError(try invalid.validate())
        }
    }

    @MainActor func testExistingPasskeyOfflineAssertionAndRequestBoundaries() async throws {
        let sdk = try await Self.client()
        let cache = try await Self.passkeyCache(client: sdk)
        let request = PasskeyRequest(rpID: "example.com", clientDataHash: Data(repeating: 0, count: 32), allowedIDs: [])
        let candidates = try await Passkeys.read(client: sdk, cache: cache, request: request)
        XCTAssertEqual(candidates.count, 1)
        let candidate = try XCTUnwrap(candidates.first)
        let result = try await Passkeys.assert(client: sdk, selected: candidate, request: request, stillAuthorized: { true })
        XCTAssertEqual(result.credentialId, candidate.info.credentialId)
        XCTAssertEqual(result.userHandle, Data("abcd".utf8))
        XCTAssertFalse(result.signature.isEmpty)
        XCTAssertGreaterThanOrEqual(result.authenticatorData.count, 37)
        let another = PasskeyRequest(rpID: "example.com", clientDataHash: Data(repeating: 1, count: 32), allowedIDs: [candidate.info.credentialId])
        let second = try await Passkeys.assert(client: sdk, selected: candidate, request: another, stillAuthorized: { true })
        XCTAssertNotEqual(result.signature, second.signature)
        for invalid in [
            PasskeyRequest(rpID: "evil.example.com", clientDataHash: request.clientDataHash, allowedIDs: []),
            PasskeyRequest(rpID: "example.com", clientDataHash: request.clientDataHash, allowedIDs: [Data([1, 2])]),
            PasskeyRequest(rpID: "example.com", clientDataHash: request.clientDataHash, allowedIDs: [], userHandle: Data("other".utf8))
        ] {
            let matches = try await Passkeys.read(client: sdk, cache: cache, request: invalid)
            XCTAssertTrue(matches.isEmpty)
            do {
                _ = try await Passkeys.assert(client: sdk, selected: candidate, request: invalid, stillAuthorized: { true })
                XCTFail("A mismatched request must not sign")
            } catch {}
        }
        do {
            _ = try await Passkeys.assert(client: sdk, selected: candidate, request: request, stillAuthorized: { false })
            XCTFail("A locked vault must not sign")
        } catch {}
        actor AuthorizationProbe {
            var calls = 0
            func check() -> Bool { calls += 1; return calls == 1 }
        }
        let probe = AuthorizationProbe()
        do {
            _ = try await Passkeys.assert(client: sdk, selected: candidate, request: request,
                stillAuthorized: { await probe.check() })
            XCTFail("Revoking authorization during the SDK call must prevent completion")
        } catch {}
        XCTAssertThrowsError(try PasskeyRequest(rpID: "example.com/path", clientDataHash: request.clientDataHash, allowedIDs: []).validate())
        XCTAssertThrowsError(try PasskeyRequest(rpID: "example.com", clientDataHash: Data(), allowedIDs: []).validate())
        let legacy = try await Self.passkeyCache(client: sdk, counter: "1")
        let legacyMatches = try await Passkeys.read(client: sdk, cache: legacy, request: request)
        XCTAssertTrue(legacyMatches.isEmpty)
        let nondiscoverable = try await Self.passkeyCache(client: sdk, discoverable: "false")
        let hidden = try await Passkeys.read(client: sdk, cache: nondiscoverable, request: request)
        XCTAssertTrue(hidden.isEmpty)
        let session = isolatedVaultSession()
        session.cache = cache
        await session.unlockFixture()
        await session.loadPasskeys(for: request)
        XCTAssertEqual(session.passkeys.count, 1)
        session.lock()
        XCTAssertTrue(session.passkeys.isEmpty)
        let lockedResult = await session.assertPasskey(id: candidate.id, request: request)
        XCTAssertNil(lockedResult)
    }

    func testLoginEditorOTPAddPreserveReplaceRemoveAndRejectInvalid() async throws {
        let sdk = try await Self.client()
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        var draft = LoginDraft(name: "Public OTP fixture", username: "public", password: "fixture", totp: seed)
        var payload = try await LoginDraft.payload(raw: nil, draft: draft, client: sdk)
        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains(seed))
        var encrypted = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        var view = try await sdk.vault().ciphers().decrypt(cipher: encrypted.sdkValue())
        XCTAssertEqual(view.login?.totp, seed)
        XCTAssertEqual(try sdk.vault().generateTotp(key: XCTUnwrap(view.login?.totp), time: Date(timeIntervalSince1970: 59)).code, "287082")
        draft.notes = "Unrelated edit"
        payload = try await LoginDraft.payload(raw: payload, draft: draft, client: sdk)
        encrypted = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        view = try await sdk.vault().ciphers().decrypt(cipher: encrypted.sdkValue())
        XCTAssertEqual(view.login?.totp, seed)
        draft.totp = "otpauth://totp/Public?secret=JBSWY3DPEHPK3PXP&issuer=Fixture"
        payload = try await LoginDraft.payload(raw: payload, draft: draft, client: sdk)
        encrypted = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        view = try await sdk.vault().ciphers().decrypt(cipher: encrypted.sdkValue())
        XCTAssertEqual(view.login?.totp, draft.totp)
        draft.totp = ""
        payload = try await LoginDraft.payload(raw: payload, draft: draft, client: sdk)
        encrypted = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        view = try await sdk.vault().ciphers().decrypt(cipher: encrypted.sdkValue())
        XCTAssertNil(view.login?.totp)
        draft.totp = "otpauth://hotp/Public?secret=JBSWY3DPEHPK3PXP"
        do {
            _ = try await LoginDraft.payload(raw: payload, draft: draft, client: sdk)
            XCTFail("Unsupported setup must not produce a write payload")
        } catch {}
    }

    func testOfficialSDKPasswordGeneratorSettings() async throws {
        let sdk = try await Self.client()
        for symbols in [false, true] {
            let result = try sdk.generators().password(settings: PasswordGeneratorRequest(
                lowercase: true, uppercase: true, numbers: true, special: symbols, length: 24,
                avoidAmbiguous: true, minLowercase: 1, minUppercase: 1, minNumber: 1,
                minSpecial: symbols ? 1 : nil, customRequiredChars: nil, customAllowedChars: nil, maxConsecutive: nil))
            XCTAssertEqual(result.count, 24)
            XCTAssertTrue(result.contains(where: { $0.isLowercase }))
            XCTAssertTrue(result.contains(where: { $0.isUppercase }))
            XCTAssertTrue(result.contains(where: { $0.isNumber }))
            XCTAssertEqual(result.contains(where: { !$0.isLetter && !$0.isNumber }), symbols)
        }
    }

    @MainActor func testSafariPasswordUpdateKeepsExistingPasskeyUsable() async throws {
        let sdk = try await Self.client()
        let registration = PasskeyRegistrationRequest(rpID: "example.com", userName: "public-user",
            userHandle: Data("public-handle".utf8), clientDataHash: Data(repeating: 3, count: 32), algorithms: [-7], excludedIDs: [])
        let passkey = try await PasskeyRegistration.prepare(client: sdk, request: registration, existing: [], authorized: { true })
        let password = PasswordSaveRequest(service: "example.com", username: "public-user", password: "public-password")
        let updated = try await PasswordSave.payload(raw: passkey.payload, request: password, client: sdk)
        try await PasswordSave.verify(saved: updated, payload: updated, request: password, client: sdk)
        let source = try await Self.passkeyCache(client: sdk)
        let cache = EncryptedVault(version: source.version, server: source.server, email: source.email,
            kdf: source.kdf, encryptedKey: source.encryptedKey, encryptedPrivateKey: source.encryptedPrivateKey,
            sync: try JSONSerialization.data(withJSONObject: ["ciphers": [JSONSerialization.jsonObject(with: updated)]]), syncedAt: Date())
        let assertion = PasskeyRequest(rpID: "example.com", clientDataHash: registration.clientDataHash, allowedIDs: [passkey.result.credentialId])
        let candidates = try await Passkeys.read(client: sdk, cache: cache, request: assertion)
        let result = try await Passkeys.assert(client: sdk, selected: XCTUnwrap(candidates.first), request: assertion, stillAuthorized: { true })
        XCTAssertEqual(result.credentialId, passkey.result.credentialId)
        XCTAssertFalse(result.signature.isEmpty)
    }

    func testSafariPasswordUpdatePreservesOtherFieldsAndRejectsMismatches() async throws {
        let sdk = try await Self.client()
        let draft = LoginDraft(name: "Public login", username: "public-user", password: "old-public-password",
            notes: "Keep these notes", websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP")
        let created = try await LoginDraft.payload(raw: nil, draft: draft, client: sdk)
        var before = try XCTUnwrap(JSONSerialization.jsonObject(with: created) as? [String: Any])
        var login = try XCTUnwrap(before["login"] as? [String: Any])
        login["fido2Credentials"] = [["credentialId": "opaque-passkey"]]
        login["futureLoginField"] = "preserve"
        before["login"] = login
        before["futureField"] = "preserve"
        before["folderId"] = "00000000-0000-0000-0000-000000000080"
        before["attachments"] = [["id": "public-attachment", "fileName": before["name"] as Any,
                                  "url": "https://offline.invalid/temporary"]]
        let raw = try JSONSerialization.data(withJSONObject: before)
        let request = PasswordSaveRequest(service: "https://example.com/login?temporary=value",
            username: "public-user", password: "new-public-password")
        XCTAssertEqual(try request.website, "https://example.com")
        let payload = try await PasswordSave.payload(raw: raw, request: request, client: sdk)
        let after = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        for key in before.keys where !["login", "passwordHistory", "encryptedFor", "encryptedByKeyId", "lastKnownRevisionDate"].contains(key) {
            XCTAssertTrue(NSDictionary(dictionary: ["value": before[key] as Any]).isEqual(to: ["value": after[key] as Any]), key)
        }
        let afterLogin = try XCTUnwrap(after["login"] as? [String: Any])
        for key in login.keys where !["password", "passwordRevisionDate"].contains(key) {
            XCTAssertTrue(NSDictionary(dictionary: ["value": login[key] as Any]).isEqual(to: ["value": afterLogin[key] as Any]), key)
        }
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        let clear = try await sdk.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        XCTAssertEqual(clear.login?.password, request.password)
        XCTAssertEqual(clear.notes, draft.notes)
        XCTAssertEqual(clear.login?.totp, draft.totp)
        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains(request.password))
        let history = try XCTUnwrap(after["passwordHistory"] as? [[String: Any]])
        XCTAssertEqual(history.count, 1)
        try await PasswordSave.verify(saved: payload, payload: payload, request: request, client: sdk)
        var normalized = after
        var attachments = try XCTUnwrap(normalized["attachments"] as? [[String: Any]])
        attachments[0]["url"] = "https://offline.invalid/renewed"
        normalized["attachments"] = attachments
        try await PasswordSave.verify(saved: JSONSerialization.data(withJSONObject: normalized), payload: payload, request: request, client: sdk)
        var tampered = after
        var changedLogin = afterLogin
        changedLogin["totp"] = NSNull()
        tampered["login"] = changedLogin
        do {
            try await PasswordSave.verify(saved: JSONSerialization.data(withJSONObject: tampered), payload: payload, request: request, client: sdk)
            XCTFail("Reject a response that loses the OTP")
        } catch {}
        for mismatch in [PasswordSaveRequest(service: "unrelated.example.net", username: request.username, password: request.password),
                         PasswordSaveRequest(service: request.service, username: "other-user", password: request.password)] {
            do {
                _ = try await PasswordSave.payload(raw: raw, request: mismatch, client: sdk)
                XCTFail("Never update another website or account")
            } catch {}
        }
        for key in ["reprompt", "organizationId", "deletedDate"] {
            var blocked = before
            blocked[key] = key == "reprompt" ? 1 : "unsupported"
            do {
                _ = try await PasswordSave.payload(raw: JSONSerialization.data(withJSONObject: blocked), request: request, client: sdk)
                XCTFail("Protected items must not be updated")
            } catch {}
        }
        let newPayload = try await PasswordSave.payload(raw: nil, request: request, client: sdk)
        try await PasswordSave.verify(saved: newPayload, payload: newPayload, request: request, client: sdk)
        // Vaultwarden serializes missing custom fields as [], not null.
        var serverResponse = try XCTUnwrap(JSONSerialization.jsonObject(with: newPayload) as? [String: Any])
        serverResponse["fields"] = [] as [String]
        try await PasswordSave.verify(saved: JSONSerialization.data(withJSONObject: serverResponse),
            payload: newPayload, request: request, client: sdk)
        let manual = PasswordSaveRequest(service: "https://different.example.org/login?state=public-fixture", username: "new-public-user", password: "new-public-password")
        let manuallyUpdated = try await PasswordSave.payload(raw: raw, request: manual, client: sdk, explicitSelection: true)
        try await PasswordSave.verify(saved: manuallyUpdated, payload: manuallyUpdated, request: manual, client: sdk)
        let manualCipher = try JSONDecoder().decode(EncryptedCipher.self, from: manuallyUpdated)
        let manualView = try await sdk.vault().ciphers().decrypt(cipher: manualCipher.sdkValue())
        XCTAssertEqual(manualView.login?.username, manual.username)
        XCTAssertEqual(manualView.login?.totp, draft.totp)
        XCTAssertEqual(manualView.notes, draft.notes)
        XCTAssertEqual(manualView.login?.uris?.compactMap(\.uri), ["https://example.com", "https://different.example.org"])
        let newCipher = try JSONDecoder().decode(EncryptedCipher.self, from: newPayload)
        let newView = try await sdk.vault().ciphers().decrypt(cipher: newCipher.sdkValue())
        XCTAssertEqual(newView.login?.uris?.first?.uri, "https://example.com")
        for service in ["javascript:alert(1)", "https://user:secret@example.com", "https://", "file:///tmp/test"] {
            XCTAssertThrowsError(try PasswordSaveRequest(service: service, username: "test", password: "test").website)
        }
        XCTAssertThrowsError(try PasswordSaveRequest(service: "example.com", username: "test", password: "").website)
    }

    func testUnknownModesNeverMatchAndStrictNewSecrets() async throws {
        for raw in [-1, 6, 255, 256, 1000] {
            let item = VaultItem(id: "fixture", name: "test", username: nil, password: nil, notes: nil,
                uris: [.init(uri: "https://example.com", match: LoginMatch.sdk(raw), uriChecksum: nil)],
                requiresMasterPassword: false, isLogin: true)
            XCTAssertFalse(DomainMatcher.matches(item, services: ["https://example.com", "https://accounts.example.com"]))
            XCTAssertTrue(LoginMatch.label(raw)?.contains("Unknown") == true)
        }
        let base = "JBSWY3DPEHPK3PXP"
        XCTAssertEqual(try OTPSecret.normalize("jbsw-y3dp ehpk-3pxp"), base)
        XCTAssertEqual(try OTPSecret.normalize("steam://jbswy3dpehpk3pxp"), "steam://" + base)
        XCTAssertEqual(try OTPSecret.normalize(base + "AA======"), base + "AA")
        for value in ["ABC", "JBSWY3DPEHPK3PX", base + "A", base + "AAA", base + "AAAAAA",
                      base + "AB", base + "AA=", base + "======", base + "=A", base + "8A", "steam://ABC"] {
            XCTAssertThrowsError(try OTPSecret.normalize(value), value)
            XCTAssertThrowsError(try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/App?secret=" + value))))
        }
        let client = try await Self.client()
        do {
            _ = try await LoginDraft.payload(raw: nil, draft: .init(name: "Public", totp: "ABC"), client: client)
            XCTFail("New short seeds must fail")
        } catch { }
    }

    func testUnrelatedEditPreservesAShortLegacyOTPSecret() async throws {
        let client = try await Self.client()
        // Reuse a field encrypted under the same item key to simulate an older seed.
        var draft = LoginDraft(name: "Public fixture", username: "JBSWY3DP")
        let bytes = try await LoginDraft.payload(raw: nil, draft: draft, client: client)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        var login = try XCTUnwrap(object["login"] as? [String: Any])
        login["totp"] = login["username"]
        object["login"] = login
        draft.notes = "Unrelated change"
        draft.totp = draft.username
        let edited = try await LoginDraft.payload(raw: JSONSerialization.data(withJSONObject: object), draft: draft, client: client)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: edited)
        let checked = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        XCTAssertEqual(checked.login?.totp, draft.totp)
    }

    func testLoginCreateEditPreservesOpaqueFieldsAndPasswordHistory() async throws {
        let sdk = try await Self.client()
        let draft = LoginDraft(name: "Public new login", username: "public-user", password: "public-password",
            notes: "Public note", websites: "https://example.com")
        let created = try await LoginDraft.payload(raw: nil, draft: draft, client: sdk)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: created) as? [String: Any])
        let original = try JSONDecoder().decode(EncryptedCipher.self, from: created)
        XCTAssertNotNil(original.key)
        XCTAssertFalse(String(decoding: created, as: UTF8.self).contains("public-password"))
        var login = try XCTUnwrap(object["login"] as? [String: Any])
        login["fido2Credentials"] = [["credentialId": "opaque-passkey-fixture"]]
        login["autofillOnPageLoad"] = true
        var websiteEntries = try XCTUnwrap(login["uris"] as? [[String: Any]])
        websiteEntries[0]["match"] = 1
        websiteEntries[0]["futureWebsiteMetadata"] = "preserve"
        login["uris"] = websiteEntries
        object["login"] = login
        object["folderId"] = "00000000-0000-0000-0000-000000000080"
        object["futureField"] = "opaque-future-field"
        object["passwordHistory"] = [["password": "opaque-old-history", "lastUsedDate": "2025-01-01T00:00:00Z"]]
        // SDK reader accepts empty attachment metadata; preserve the original structure.
        object["attachments"] = [["id": "opaque-attachment", "fileName": original.name as Any]]
        let raw = try JSONSerialization.data(withJSONObject: object)
        var changed = draft
        changed.name = "Public edited login"
        changed.password = "new-public-password"
        changed.websites += "\nhttps://second.example.com"
        let edited = try await LoginDraft.payload(raw: raw, draft: changed, client: sdk)
        let after = try XCTUnwrap(JSONSerialization.jsonObject(with: edited) as? [String: Any])
        let mapped = try JSONDecoder().decode(EncryptedCipher.self, from: edited)
        let decrypted = try await sdk.vault().ciphers().decrypt(cipher: mapped.sdkValue())
        XCTAssertEqual(decrypted.login?.password, changed.password)
        XCTAssertEqual(decrypted.name, changed.name)
        XCTAssertEqual(after["key"] as? String, object["key"] as? String)
        XCTAssertEqual(after["lastKnownRevisionDate"] as? String, original.revisionDate)
        for key in ["attachments", "folderId", "futureField"] {
            XCTAssertTrue(NSDictionary(dictionary: ["value": after[key] as Any]).isEqual(to: ["value": object[key] as Any]))
        }
        let afterLogin = try XCTUnwrap(after["login"] as? [String: Any])
        XCTAssertEqual(afterLogin["fido2Credentials"] as? [[String: String]], login["fido2Credentials"] as? [[String: String]])
        XCTAssertEqual(afterLogin["autofillOnPageLoad"] as? Bool, true)
        let afterWebsites = try XCTUnwrap(afterLogin["uris"] as? [[String: Any]])
        XCTAssertEqual(afterWebsites[0]["match"] as? Int, 1)
        XCTAssertEqual(afterWebsites[0]["futureWebsiteMetadata"] as? String, "preserve")
        let history = try XCTUnwrap(after["passwordHistory"] as? [[String: Any]])
        XCTAssertEqual(history.count, 2)
        XCTAssertEqual(history.last?["password"] as? String, "opaque-old-history")
        XCTAssertNotEqual(history.first?["password"] as? String, draft.password)
        let first = try XCTUnwrap(history.first?["password"] as? String)
        // Decrypt the new history entry through the SDK using the same item key.
        var historyCipher = try mapped.sdkValue()
        historyCipher = Cipher(id: historyCipher.id, organizationId: nil, folderId: nil, collectionIds: [],
            key: historyCipher.key, name: first, notes: nil, type: .login, login: nil, identity: nil,
            card: nil, secureNote: nil, sshKey: nil, bankAccount: nil, driversLicense: nil, passport: nil,
            favorite: false, reprompt: .none, organizationUseTotp: false, edit: false, permissions: nil,
            viewPassword: true, localData: nil, attachments: nil, fields: nil, passwordHistory: nil,
            creationDate: Date(), deletedDate: nil, revisionDate: Date(), archivedDate: nil, data: nil, partialData: nil)
        let historical = try await sdk.vault().ciphers().decrypt(cipher: historyCipher)
        XCTAssertEqual(historical.name, draft.password)
        object.removeValue(forKey: "key")
        do {
            _ = try await LoginDraft.payload(raw: JSONSerialization.data(withJSONObject: object), draft: changed, client: sdk)
            XCTFail("Unkeyed items must not be partially migrated")
        } catch {}
    }

    func testSDKPasswordAndExportedKeyUnlockSameEncryptedLogin() async throws {
        let sdk = try await Self.passwordClient()
        let view = CipherView(id: "00000000-0000-0000-0000-000000000002", organizationId: nil,
            folderId: nil, collectionIds: [], key: nil, name: "Vault fixture name", notes: "Fixture note",
            type: .login, login: LoginView(username: "fixture-user", password: "fixture-secret", passwordRevisionDate: nil,
                uris: [LoginUriView(uri: "https://example.com/login", match: .host, uriChecksum: nil)],
                totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", autofillOnPageLoad: nil, fido2Credentials: nil),
            identity: nil, card: nil, secureNote: nil, sshKey: nil, bankAccount: nil, driversLicense: nil,
            passport: nil, favorite: false, reprompt: .none, organizationUseTotp: false, edit: false,
            permissions: nil, viewPassword: true, localData: nil, attachments: nil,
            attachmentDecryptionFailures: nil, fields: [FieldView(name: "Extra website", value: "https://extra.example.com", type: .text, linkedId: nil), FieldView(name: "Recovery", value: "fixture-recovery", type: .hidden, linkedId: nil)], passwordHistory: nil,
            creationDate: Date(), deletedDate: nil, revisionDate: Date(), archivedDate: nil, partial: false)
        let encrypted = try await sdk.vault().ciphers().encrypt(cipherView: view).cipher
        let key = try await sdk.crypto().getUserEncryptionKey()
        XCTAssertEqual(key, TEST_USER_KEY)
        let second = try await Self.client(key: key)
        // Reprompt must also work after biometric-style key initialization.
        _ = try await second.auth().validatePasswordUserKey(password: TEST_PASSWORD, encryptedUserKey: MASTER_KEY_WRAPPED_USER_KEY)
        let decrypted = try await second.vault().ciphers().decrypt(cipher: encrypted)
        XCTAssertEqual(decrypted.name, view.name)
        XCTAssertEqual(decrypted.login?.password, "fixture-secret")

        // Exercise the actual server-response mapping and cache envelope, not just SDK types.
        var object: [String: Any] = ["id": view.id!, "type": 1, "revisionDate": "2026-10-10T00:00:00.000Z"]
        object["key"] = encrypted.key
        object["name"] = encrypted.name
        object["notes"] = encrypted.notes
        object["data"] = encrypted.data
        if let login = encrypted.login {
            object["login"] = ["username": login.username as Any, "password": login.password as Any,
                               "totp": login.totp as Any, "uris": login.uris?.map { ["uri": $0.uri as Any, "match": 1, "uriChecksum": $0.uriChecksum as Any] } ?? []]
        }
        object["fields"] = encrypted.fields?.map { ["name": $0.name as Any, "value": $0.value as Any, "type": $0.type.rawValue] }
        let raw = try JSONSerialization.data(withJSONObject: [
            "profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object]
        ])
        let vault = EncryptedVault(version: 1, server: "https://example.com", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: Date())
        let serialized = try JSONEncoder().encode(vault)
        let decoded = try JSONDecoder().decode(EncryptedVault.self, from: serialized)
        // Upgrade an old cache without touching the actual shared user vault.
        var legacy = try XCTUnwrap(JSONSerialization.jsonObject(with: serialized) as? [String: Any])
        legacy["autoFillLookup"] = ["version": 1, "domains": ["lookup-only.example": [view.id!]], "fallbackIDs": []] as [String: Any]
        let migrationURL = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".json")
        defer { try? FileManager.default.removeItem(at: migrationURL) }
        try JSONSerialization.data(withJSONObject: legacy).write(to: migrationURL)
        let migrated = try XCTUnwrap(VaultStorage.load(from: migrationURL))
        XCTAssertEqual(migrated.sync, vault.sync)
        XCTAssertEqual(migrated.encryptedKey, vault.encryptedKey)
        let rewritten = try Data(contentsOf: migrationURL)
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: rewritten) as? [String: Any])
        XCTAssertNil(fields["autoFillLookup"])
        XCTAssertFalse(String(decoding: rewritten, as: UTF8.self).contains("lookup-only.example"))
        _ = try VaultStorage.load(from: migrationURL)
        XCTAssertEqual(try Data(contentsOf: migrationURL), rewritten)

        let mapped = try decoded.response().ciphers[0].sdkValue()
        let contents = Data("Public attachment contents".utf8)
        let attachment = AttachmentView(id: "public-attachment", url: nil, size: nil, sizeName: nil,
            fileName: "fixture.txt", key: nil)
        let attachmentResult = try second.vault().attachments().encryptBuffer(cipher: mapped, attachment: attachment, buffer: contents)
        var attachmentObject = object
        let encryptedAttachment = attachmentResult.attachment
        var attachmentFields: [String: Any] = ["id": "public-attachment"]
        attachmentFields["fileName"] = encryptedAttachment.fileName
        attachmentFields["key"] = encryptedAttachment.key
        attachmentObject["attachments"] = [attachmentFields]
        let attachmentRaw = try JSONSerialization.data(withJSONObject: attachmentObject)
        XCTAssertFalse(String(decoding: attachmentRaw, as: UTF8.self).contains("fixture.txt"))
        let attachmentCipher = try JSONDecoder().decode(EncryptedCipher.self, from: attachmentRaw).sdkValue()
        let attachmentView = try await second.vault().ciphers().decrypt(cipher: attachmentCipher)
        let attachmentMetadata = try XCTUnwrap(attachmentView.attachments?.first)
        XCTAssertEqual(attachmentMetadata.fileName, "fixture.txt")
        XCTAssertEqual(try second.vault().attachments().decryptBuffer(cipher: attachmentCipher,
            attachment: attachmentMetadata, buffer: attachmentResult.contents), contents)
        var corruptAttachment = attachmentResult.contents
        corruptAttachment[corruptAttachment.count - 1] ^= 1
        XCTAssertThrowsError(try second.vault().attachments().decryptBuffer(cipher: attachmentCipher,
            attachment: attachmentMetadata, buffer: corruptAttachment))

        let roundTrip = try await second.vault().ciphers().decrypt(cipher: mapped)
        XCTAssertEqual(roundTrip.login?.password, "fixture-secret")
        XCTAssertEqual(roundTrip.notes, "Fixture note")
        XCTAssertEqual(roundTrip.login?.uris?.first?.uri, "https://example.com/login")
        XCTAssertEqual(roundTrip.login?.totp, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        XCTAssertEqual(roundTrip.fields?.last?.value, "fixture-recovery")
        XCTAssertEqual(roundTrip.fields?.last?.type, .hidden)
        XCTAssertFalse(String(decoding: raw, as: UTF8.self).contains("fixture-secret"))
        XCTAssertFalse(String(decoding: serialized, as: UTF8.self).contains(key))
        XCTAssertFalse(String(decoding: raw, as: UTF8.self).contains("Vault fixture name"))

        // The update must preserve opaque fields, including ones the UI cannot map.
        object["folderId"] = "00000000-0000-0000-0000-000000000003"
        object["favorite"] = true
        object["attachments"] = [["id": "opaque-attachment", "key": "unchanged-ciphertext"]]
        object["passwordHistory"] = [["password": "unchanged-history"]]
        var originalLogin = object["login"] as! [String: Any]
        originalLogin["fido2Credentials"] = [["credentialId": "unchanged-passkey"]]
        object["login"] = originalLogin
        let setup = "otpauth://totp/New?secret=JBSWY3DPEHPK3PXP"
        let update = try await OTPUpdate.payload(raw: JSONSerialization.data(withJSONObject: object), seed: setup, client: second)
        let updatedObject = try JSONSerialization.jsonObject(with: update) as! [String: Any]
        for field in ["key", "name", "notes", "fields", "folderId", "favorite", "attachments", "passwordHistory"] {
            XCTAssertEqual(NSDictionary(dictionary: [field: object[field] as Any]),
                           NSDictionary(dictionary: [field: updatedObject[field] as Any]))
        }
        var updatedLogin = updatedObject["login"] as! [String: Any]
        updatedLogin.removeValue(forKey: "totp")
        originalLogin.removeValue(forKey: "totp")
        XCTAssertEqual(NSDictionary(dictionary: originalLogin), NSDictionary(dictionary: updatedLogin))
        XCTAssertEqual(updatedObject["lastKnownRevisionDate"] as? String, object["revisionDate"] as? String)
        XCTAssertFalse(String(decoding: update, as: UTF8.self).contains("JBSWY3DPEHPK3PXP"))
        let savedCipher = try JSONDecoder().decode(EncryptedCipher.self, from: update)
        let savedView = try await second.vault().ciphers().decrypt(cipher: savedCipher.sdkValue())
        XCTAssertEqual(savedView.login?.totp, setup)
        XCTAssertEqual(savedView.login?.password, roundTrip.login?.password)

        // Corrupt authenticated ciphertext: fail closed, never return a partial login.
        object["name"] = "2.invalid|invalid|invalid"
        object.removeValue(forKey: "data")
        let damaged = try JSONDecoder().decode(EncryptedCipher.self, from: JSONSerialization.data(withJSONObject: object))
        do {
            _ = try await second.vault().ciphers().decrypt(cipher: damaged.sdkValue())
            XCTFail("Tampered ciphertext must fail")
        } catch { }
    }

    func testOfficialSDKOTPMatchesRFC6238AndRefreshes() throws {
        let sdk = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        let key = "otpauth://totp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30"
        let first = try sdk.vault().generateTotp(key: key, time: Date(timeIntervalSince1970: 59))
        XCTAssertEqual(first.code, "94287082")
        XCTAssertEqual(first.period, 30)
        let next = try sdk.vault().generateTotp(key: key, time: Date(timeIntervalSince1970: 1_111_111_109))
        XCTAssertEqual(next.code, "07081804")
    }

    func testSetupLinkValidation() throws {
        let valid = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP&issuer=Example")))
        XCTAssertEqual(valid.label, "Example:user")
        XCTAssertEqual(valid.issuer, "Example")
        for invalid in ["https://example.com/?secret=ABC", "otpauth://hotp/Test?secret=ABC",
                        "otpauth://totp/Test", "otpauth://totp/Test?secret=1234",
                        "otpauth://totp/Test?secret=ABC&secret=DEF", "otpauth://totp/Test?secret=ABC&period=0",
                        "otpauth://totp/Test?secret=ABC&algorithm=MD5", "otpauth://totp/Test?secret=ABC&digits=9"] {
            XCTAssertThrowsError(try OTPSetup(url: XCTUnwrap(URL(string: invalid))))
        }
    }

    func testOldItemKeyUpgradeAndUnsupportedUpdateRejection() async throws {
        let sdk = try await Self.client()
        // The SDK encrypts folder names under the user key, like unkeyed legacy fields.
        let legacyName = try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: "Older login", revisionDate: Date())).name
        var object: [String: Any] = ["id": "358f2b2b-9326-4e5e-94a8-b18100bb0908", "type": 1,
            "revisionDate": "2024-05-31T11:20:58.4566667Z",
            "name": legacyName,
            "login": [:] as [String: Any]]
        let seed = "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP"
        let before = try JSONDecoder().decode(EncryptedCipher.self, from: JSONSerialization.data(withJSONObject: object))
        let original = try await sdk.vault().ciphers().decrypt(cipher: before.sdkValue())
        let payload = try await OTPUpdate.payload(raw: JSONSerialization.data(withJSONObject: object), seed: seed, client: sdk)
        let after = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        XCTAssertNotNil(after.key)
        let view = try await sdk.vault().ciphers().decrypt(cipher: after.sdkValue())
        XCTAssertEqual(view.name, original.name)
        XCTAssertEqual(view.login?.totp, seed)
        for (field, value) in [("reprompt", 1 as Any), ("organizationId", UUID().uuidString as Any),
                                ("attachments", [["id": "old-attachment"]] as Any)] {
            object[field] = value
            do {
                _ = try await OTPUpdate.payload(raw: JSONSerialization.data(withJSONObject: object), seed: seed, client: sdk)
                XCTFail("Unsupported update must not produce a payload")
            } catch { }
            object.removeValue(forKey: field)
        }
    }

    func testCodeIndexContainsOnlyApprovedMetadata() throws {
        let item = VaultItem(id: "00000000-0000-0000-0000-000000000009", name: "PRIVATE_ITEM_NAME",
            username: "PRIVATE_USERNAME", password: "PRIVATE_PASSWORD", notes: "PRIVATE_NOTES",
            uris: [LoginUriView(uri: "https://example.com/PRIVATE_PATH?token=PRIVATE_QUERY#PRIVATE_FRAGMENT", match: .host, uriChecksum: nil),
                   LoginUriView(uri: "https://example.com/duplicate", match: nil, uriChecksum: nil)],
            requiresMasterPassword: false, totp: "PRIVATE_OTP_SECRET", isLogin: true)
        let identities = AutoFillIndex.identities(for: [item])
        XCTAssertEqual(identities.count, 1)
        let identity = try XCTUnwrap(identities.first)
        XCTAssertEqual(identity.serviceIdentifier.identifier, "example.com")
        XCTAssertEqual(identity.serviceIdentifier.type, .domain)
        XCTAssertEqual(identity.recordIdentifier, item.id)
        XCTAssertEqual(identity.label, "Vault code")
        // Apple's required user field must never receive the vault username.
        XCTAssertFalse(identity.user.contains("PRIVATE_"))
        let archive = try NSKeyedArchiver.archivedData(withRootObject: identity, requiringSecureCoding: true)
        XCTAssertNil(archive.range(of: Data("PRIVATE_".utf8)))
        let copy = try XCTUnwrap(NSKeyedUnarchiver.unarchivedObject(ofClass: ASOneTimeCodeCredentialIdentity.self, from: archive))
        XCTAssertEqual(copy.label, "Vault code")
        XCTAssertEqual(copy.serviceIdentifier.identifier, "example.com")
    }

    func testCodeIndexExcludesUnsafeRulesAndMissingCodes() {
        func item(uri: String = "https://example.com", match: UriMatchType? = .host,
                  id: String = "00000000-0000-0000-0000-000000000009",
                  reprompt: Bool = false, seed: String? = "PUBLIC_TEST_SEED", isLogin: Bool = true) -> VaultItem {
            VaultItem(id: id, name: "Private name", username: "Private user", password: "Private password", notes: nil,
                      uris: [LoginUriView(uri: uri, match: match, uriChecksum: nil)],
                      requiresMasterPassword: reprompt, totp: seed, isLogin: isLogin)
        }
        let excluded = [item(match: .never), item(match: .exact), item(match: .regularExpression),
                        item(match: .startsWith), item(uri: "https://username:password@example.com"),
                        item(uri: "ftp://example.com"), item(id: "PRIVATE_USERNAME"), item(reprompt: true),
                        item(seed: nil), item(seed: ""), item(isLogin: false)]
        XCTAssertTrue(AutoFillIndex.identities(for: excluded).isEmpty)
        XCTAssertTrue(AutoFillIndex.identities(for: []).isEmpty)
        XCTAssertEqual(AutoFillIndex.identities(for: [item(match: .domain)]).count, 1)
    }

    @MainActor func testAppleCodeIndexRoundTripOnEmptySimulator() async throws {
        #if targetEnvironment(simulator)
        guard try VaultStorage.load() == nil else { throw XCTSkip("Do not modify a signed-in simulator's index.") }
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { throw XCTSkip("Enable Vault AutoFill in the simulator first.") }
        guard await store.credentialIdentities().isEmpty else { throw XCTSkip("Do not modify existing simulator identities.") }
        let item = VaultItem(id: "00000000-0000-0000-0000-000000000009", name: "PRIVATE_ITEM_NAME",
            username: "PRIVATE_USERNAME", password: "PRIVATE_PASSWORD", notes: nil,
            uris: [LoginUriView(uri: "https://example.com/private?secret=private", match: .host, uriChecksum: nil)],
            requiresMasterPassword: false, totp: "PRIVATE_OTP_SECRET", isLogin: true)
        _ = try await AutoFillIndex.replace(items: [item])
        do {
            let stored = await store.credentialIdentities(credentialIdentityTypes: .oneTimeCode)
            XCTAssertEqual(stored.count, 1)
            let identity = try XCTUnwrap(stored.first as? ASOneTimeCodeCredentialIdentity)
            XCTAssertEqual(identity.serviceIdentifier.identifier, "example.com")
            XCTAssertEqual(identity.label, "Vault code")
            XCTAssertEqual(identity.recordIdentifier, item.id)
            XCTAssertFalse(identity.user.contains("PRIVATE_"))
            // Replacement removes deleted code entries, rather than accumulating them.
            _ = try await AutoFillIndex.replace(items: [])
            let empty = await store.credentialIdentities()
            XCTAssertTrue(empty.isEmpty)
            _ = try await AutoFillIndex.replace(items: [item])
            try await AutoFillIndex.clear()
            let cleared = await store.credentialIdentities()
            XCTAssertTrue(cleared.isEmpty)
        } catch {
            try? await AutoFillIndex.clear()
            throw error
        }
        #else
        throw XCTSkip("Index integration fixtures run only on an empty simulator.")
        #endif
    }

    func testLargeVaultReadPerformanceAndSelection() async throws {
        let sdk = try await Self.client()
        let encrypted = try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: "Public performance fixture", revisionDate: Date())).name
        let rows: [[String: Any]] = (0..<400).map { index in
            ["id": String(format: "00000000-0000-0000-0000-%012d", index), "type": 1,
             "name": encrypted, "notes": encrypted, "revisionDate": "2026-10-10T12:34:56.1234567Z",
             "login": ["username": encrypted, "password": encrypted],
             "fields": [["name": encrypted, "value": encrypted, "type": 0]]]
        }
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": rows])
        let response = try JSONDecoder().decode(SyncResponse.self, from: raw)
        let start = ContinuousClock.now
        let result = try await VaultReader.read(client: sdk, response: response, scope: .fullVault)
        print("PUBLIC_FIXTURE_READ_400: \(start.duration(to: .now))")
        XCTAssertEqual(result.items.count, 400)
        XCTAssertEqual(result.skipped, 0)
        XCTAssertTrue(result.items.allSatisfy { $0.password == "Public performance fixture" && $0.fields.first?.value == "Public performance fixture" })
        let targetID = "00000000-0000-0000-0000-000000000399"
        let fullPicker = try await VaultReader.read(client: sdk, response: response,
            scope: .autoFill(recordID: nil))
        XCTAssertEqual(fullPicker.items.count, 400)
        let targetStart = ContinuousClock.now
        let selected = try await VaultReader.read(client: sdk, response: response, scope: .autoFill(recordID: targetID))
        print("PUBLIC_FIXTURE_SELECTED_1_OF_400: \(targetStart.duration(to: .now))")
        XCTAssertEqual(selected.items.map(\.id), [targetID])
        let missing = try await VaultReader.read(client: sdk, response: response, scope: .autoFill(recordID: UUID().uuidString))
        XCTAssertTrue(missing.items.isEmpty)

        var damaged = rows[0]
        damaged["name"] = "2.invalid|invalid|invalid"
        let invalidCipher = try JSONDecoder().decode(EncryptedCipher.self, from: JSONSerialization.data(withJSONObject: damaged))
        let mixed = SyncResponse(profile: response.profile, ciphers: [invalidCipher, response.ciphers[399]])
        let mixedResult = try await VaultReader.read(client: sdk, response: mixed, scope: .fullVault)
        XCTAssertEqual(mixedResult.items.map(\.id), [targetID])
        XCTAssertEqual(mixedResult.skipped, 1)
        let targetResult = try await VaultReader.read(client: sdk, response: mixed, scope: .autoFill(recordID: targetID))
        XCTAssertEqual(targetResult.items.map(\.id), [targetID])
        XCTAssertEqual(targetResult.skipped, 0)
        let cancel = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await VaultReader.read(client: sdk, response: response, scope: .fullVault)
        }
        do { _ = try await cancel.value; XCTFail("Cancelled reads must not return decrypted items") }
        catch is CancellationError { }

        // Format-style parsing must preserve both whole and fractional server dates.
        let date = try response.ciphers[0].sdkValue().revisionDate
        XCTAssertGreaterThan(date.timeIntervalSince1970, 1_700_000_000)
        damaged["revisionDate"] = "2026-10-10T12:34:56Z"
        let whole = try JSONDecoder().decode(EncryptedCipher.self, from: JSONSerialization.data(withJSONObject: damaged))
        XCTAssertEqual(date.timeIntervalSince(try whole.sdkValue().revisionDate), 0.1234567, accuracy: 0.000001)

    }

    func testAutoFillPrivacyAfterAuthenticationAndBackgrounding() {
        var privacy = AutoFillPrivacy()
        // Face ID can make the host inactive, then return success well before
        // iOS delivers the host-active notification.
        privacy.willResignActive()
        XCTAssertTrue(privacy.covered)
        privacy.didUnlock()
        XCTAssertFalse(privacy.covered)
        // An interruption after unlock must still hide the vault.
        privacy.willResignActive()
        XCTAssertTrue(privacy.covered)
        privacy.didEnterBackground()
        privacy.didUnlock() // Stale completion must not reveal a backgrounded UI.
        XCTAssertTrue(privacy.covered)
        privacy.didBecomeActive()
        XCTAssertFalse(privacy.covered)
    }

    @MainActor func testOfflineSessionUnlockLockAndInterruptedUnlock() async throws {
        let sdk = try await Self.client()
        let name = try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: "Public offline fixture", revisionDate: Date())).name
        let raw = try JSONSerialization.data(withJSONObject: [
            "profile": ["id": "00000000-0000-0000-0000-000000000001"],
            "ciphers": [["id": "00000000-0000-0000-0000-000000000002", "type": 1,
                         "name": name, "revisionDate": "2026-10-10T00:00:00Z", "login": [:]]]] as [String: Any])
        let session = isolatedVaultSession()
        // An unreachable server demonstrates that unlock uses only the cache.
        session.cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: Date())
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.items.first?.name, "Public offline fixture")
        session.lock()
        XCTAssertFalse(session.isUnlocked)
        XCTAssertTrue(session.items.isEmpty)
        XCTAssertNotNil(session.cache)
        await session.unlock(password: "wrong-password")
        XCTAssertFalse(session.isUnlocked)
        XCTAssertNotNil(session.error)
        XCTAssertFalse(session.busy)
        let pending = Task { await session.unlock(password: TEST_PASSWORD) }
        while !session.busy && !session.isUnlocked { await Task.yield() }
        XCTAssertTrue(session.busy)
        session.lock()
        await pending.value
        XCTAssertFalse(session.isUnlocked)
        XCTAssertTrue(session.items.isEmpty)
        XCTAssertFalse(session.busy)
        // The cancelled operation must not poison a later foreground unlock.
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(session.isUnlocked)
        session.lock()
    }

    func testEncryptedCardsIdentitiesAndNotesAreMappedBySDK() async throws {
        let sdk = try await Self.client()
        let value = "PUBLIC_NON_LOGIN_FIXTURE"
        let encrypted = try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: value, revisionDate: Date())).name
        let cardFields = ["cardholderName", "expMonth", "expYear", "code", "brand", "number"]
        let identityFields = ["title", "firstName", "middleName", "lastName", "address1", "address2", "address3",
            "city", "state", "postalCode", "country", "company", "email", "phone", "ssn", "username", "passportNumber", "licenseNumber"]
        var rows: [[String: Any]] = []
        for type in [2, 3, 4] {
            var row: [String: Any] = ["id": String(format: "00000000-0000-0000-0000-%012d", type),
                "type": type, "name": encrypted, "notes": encrypted, "revisionDate": "2026-10-10T00:00:00Z"]
            if type == 2 { row["secureNote"] = ["type": 0] }
            if type == 3 { row["card"] = Dictionary(uniqueKeysWithValues: cardFields.map { ($0, encrypted) }) }
            if type == 4 { row["identity"] = Dictionary(uniqueKeysWithValues: identityFields.map { ($0, encrypted) }) }
            rows.append(row)
        }
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": rows])
        XCTAssertFalse(String(decoding: raw, as: UTF8.self).contains(value))
        let response = try JSONDecoder().decode(SyncResponse.self, from: raw)
        let result = try await VaultReader.read(client: sdk, response: response, scope: .fullVault)
        XCTAssertEqual(result.skipped, 0)
        XCTAssertEqual(result.items.count, 3)
        XCTAssertTrue(result.items.allSatisfy { $0.notes == value && !$0.isLogin })
        let card = try XCTUnwrap(result.items.first(where: { $0.type == .card })?.card)
        XCTAssertEqual([card.cardholderName, card.expMonth, card.expYear, card.code, card.brand, card.number], Array(repeating: value, count: 6))
        let identity = try XCTUnwrap(result.items.first(where: { $0.type == .identity })?.identity)
        XCTAssertEqual([identity.title, identity.firstName, identity.middleName, identity.lastName,
            identity.address1, identity.address2, identity.address3, identity.city, identity.state,
            identity.postalCode, identity.country, identity.company, identity.email, identity.phone,
            identity.ssn, identity.username, identity.passportNumber, identity.licenseNumber], Array(repeating: value, count: 18))
        XCTAssertEqual(result.items.first(where: { $0.type == .secureNote })?.typeLabel, "Secure note")
        let picker = try await VaultReader.read(client: sdk, response: response, scope: .autoFill(recordID: nil))
        XCTAssertTrue(picker.items.isEmpty)
    }

    func testDetailShowsPasskeyCountAndFirstDateWithoutHidingOddLogins() async throws {
        let sdk = try await Self.client()
        let encrypted = try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: "Public passkey login", revisionDate: Date())).name
        func row(_ index: Int, _ passkeys: Any?) -> [String: Any] {
            var login: [String: Any] = [:]
            if let passkeys { login["fido2Credentials"] = passkeys }
            return ["id": String(format: "00000000-0000-0000-0000-%012d", index), "type": 1, "name": encrypted,
                    "revisionDate": "2026-10-10T00:00:00Z", "login": login]
        }
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [
            row(1, nil), row(2, NSNull()), row(3, []),
            row(4, [["creationDate": "2026-10-14T09:30:00.123Z"]]),
            row(5, [["creationDate": "2026-10-20T00:00:00Z"], ["creationDate": "2026-09-01T00:00:00Z"], ["creationDate": 7]]),
            row(6, "not a list")]] as [String: Any])
        let result = try await VaultReader.read(client: sdk, response: JSONDecoder().decode(SyncResponse.self, from: raw), scope: .fullVault)
        XCTAssertEqual(result.skipped, 0)
        let byID = Dictionary(uniqueKeysWithValues: result.items.map { (Int($0.id.suffix(12))!, $0) })
        XCTAssertEqual([1, 2, 3, 4, 5, 6].map { byID[$0]?.passkeyCount }, [0, 0, 0, 1, 3, 0])
        XCTAssertEqual(byID[4]?.passkeyCreated, try Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse("2026-10-14T09:30:00.123Z"))
        XCTAssertEqual(byID[5]?.passkeyCreated, try Date.ISO8601FormatStyle().parse("2026-09-01T00:00:00Z"))
        XCTAssertNil(byID[1]?.passkeyCreated)
    }

    @MainActor func testItemRepromptRequiresPasswordAndRevokesAccess() async throws {
        let sdk = try await Self.client()
        let encrypted = try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: "Public protected item", revisionDate: Date())).name
        let id = "00000000-0000-0000-0000-000000000002"
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"],
            "ciphers": [["id": id, "type": 1, "name": encrypted, "reprompt": 1,
                         "revisionDate": "2026-10-10T00:00:00Z", "login": [:]]]] as [String: Any])
        let session = isolatedVaultSession()
        session.cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: Date())
        await session.unlockFixture()
        let item = try XCTUnwrap(session.items.first)
        XCTAssertTrue(item.requiresMasterPassword)
        XCTAssertFalse(session.canReveal(item))
        let wrong = await session.authorizeItem(id, password: "wrong-password")
        XCTAssertFalse(wrong)
        XCTAssertFalse(session.canReveal(item))
        let correct = await session.authorizeItem(id, password: TEST_PASSWORD)
        XCTAssertTrue(correct)
        XCTAssertTrue(session.canReveal(item))
        session.revokeItemAccess(id)
        XCTAssertFalse(session.canReveal(item))
        let pending = Task { await session.authorizeItem(id, password: TEST_PASSWORD) }
        while !session.busy { await Task.yield() }
        session.revokeItemAccess(id)
        let abandoned = await pending.value
        XCTAssertFalse(abandoned)
        XCTAssertFalse(session.canReveal(item))
        let again = await session.authorizeItem(id, password: TEST_PASSWORD)
        XCTAssertTrue(again)
        session.lock()
        XCTAssertFalse(session.canReveal(item))
        await session.unlockFixture()
        XCTAssertFalse(session.canReveal(item))
        let picker = try await VaultReader.read(client: sdk, response: session.cache!.response(), scope: .autoFill(recordID: id))
        XCTAssertTrue(picker.items.isEmpty)
        session.lock()
    }

    func testSearchMatchesEntriesWithoutSearchingProtectedSecrets() {
        let item = VaultItem(id: "1", name: "Café account", username: "public-user", password: "DO_NOT_SEARCH",
            notes: "PRIVATE_NOTE", uris: [LoginUriView(uri: "https://example.com", match: nil, uriChecksum: nil)],
            requiresMasterPassword: false, totp: "PRIVATE_SEED", isLogin: true)
        XCTAssertTrue(VaultSearch.matches(item, query: "  CAFE  example "))
        XCTAssertTrue(VaultSearch.matches(item, query: "public-user"))
        XCTAssertFalse(VaultSearch.matches(item, query: "missing"))
        for secret in ["DO_NOT_SEARCH", "PRIVATE_NOTE", "PRIVATE_SEED"] {
            XCTAssertFalse(VaultSearch.matches(item, query: secret))
        }
        let protected = VaultItem(id: "2", name: "Protected item", username: "private-user", password: nil,
            notes: nil, uris: item.uris, requiresMasterPassword: true)
        XCTAssertTrue(VaultSearch.matches(protected, query: "protected"))
        XCTAssertFalse(VaultSearch.matches(protected, query: "private-user"))
        XCTAssertFalse(VaultSearch.matches(protected, query: "example.com"))
    }

    func testAttachmentDownloadsRejectExternalOrUnsafeURLs() throws {
        let server = try XCTUnwrap(URL(string: "https://vault.example"))
        XCTAssertNoThrow(try VaultAPI.checkedAttachmentURL("https://vault.example/attachments/a/b?token=public", server: server))
        XCTAssertNoThrow(try VaultAPI.checkedAttachmentURL("/attachments/a/b", server: server))
        for url in ["http://vault.example/attachment", "https://evil.example/attachment",
                    "https://vault.example.evil.test/attachment", "https://user:password@vault.example/a",
                    "https://vault.example:444/a", "file:///tmp/a", "https://vault.example/a#fragment"] {
            XCTAssertThrowsError(try VaultAPI.checkedAttachmentURL(url, server: server))
        }
    }

    func testWebsiteIconDomainDoesNotExposeURLSecrets() {
        func item(_ uri: String, protected: Bool = false) -> VaultItem {
            VaultItem(id: "fixture", name: "Fixture", username: "private-user", password: nil, notes: nil,
                uris: [LoginUriView(uri: uri, match: nil, uriChecksum: nil)], requiresMasterPassword: protected, isLogin: true)
        }
        XCTAssertEqual(WebsiteIconDomain.host(for: item("https://EXAMPLE.com/private?token=secret#fragment")), "example.com")
        XCTAssertNil(WebsiteIconDomain.host(for: item("https://user:password@example.com")))
        XCTAssertNil(WebsiteIconDomain.host(for: item("https://example.com", protected: true)))
        XCTAssertNil(WebsiteIconDomain.host(for: item("otpauth://totp/Example?secret=ABC")))
        for host in ["../secret", "example.com/path", "example.com?token=secret", "", ".example.com", "bad-.example", "example.com:443"] {
            XCTAssertFalse(WebsiteIconDomain.isValid(host))
        }
    }

    func testWrongPasswordCannotUnlock() async {
        do { _ = try await Self.passwordClient("wrong-password"); XCTFail("Wrong password must fail") }
        catch { }
    }

    func testBaseDomainMatchingAndOTPIndexRespectPublicSuffixBoundaries() {
        func item(_ uri: String, match: UriMatchType? = nil) -> VaultItem {
            VaultItem(id: "00000000-0000-0000-0000-000000000001", name: "Public", username: "public-user", password: "public-password", notes: nil,
                uris: [LoginUriView(uri: uri, match: match, uriChecksum: nil)], requiresMasterPassword: false,
                totp: "public-fixture", isLogin: true)
        }
        let service = "https://id.laravel.com/password?state=public-fixture"
        XCTAssertTrue(DomainMatcher.matches(item("https://cloud.laravel.com"), services: [service]))
        XCTAssertTrue(DomainMatcher.matches(item("https://laravel.com", match: .domain), services: [service]))
        XCTAssertFalse(DomainMatcher.matches(item("https://cloud.laravel.com", match: .host), services: [service]))
        XCTAssertFalse(DomainMatcher.matches(item("https://id.laravel.com/password", match: .exact), services: [service]))
        XCTAssertTrue(DomainMatcher.matches(item("https://shop.example.co.uk"), services: ["login.example.co.uk"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://first.co.uk"), services: ["second.co.uk"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://alice.github.io"), services: ["bob.github.io"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://laravel.com"), services: ["https://laravel.com.evil.test"]))
        XCTAssertNil(PublicSuffix.baseDomain("co.uk"))
        XCTAssertNil(PublicSuffix.baseDomain("127.0.0.1"))
        XCTAssertNil(PublicSuffix.baseDomain("localhost"))
        XCTAssertEqual(PublicSuffix.baseDomain("a.b.ck"), "a.b.ck")
        XCTAssertEqual(PublicSuffix.baseDomain("x.www.ck"), "www.ck")
        // Suggestions keep the saved host even when manual matching allows siblings.
        XCTAssertEqual(AutoFillIndex.identities(for: [item("https://cloud.laravel.com")]).first?.serviceIdentifier.identifier, "cloud.laravel.com")
        XCTAssertEqual(AutoFillIndex.identities(for: [item("https://cloud.laravel.com", match: .host)]).first?.serviceIdentifier.identifier, "cloud.laravel.com")
    }

    func testHostMatchingRejectsLookalikesAndNeverMatch() {
        func item(_ uri: String, match: UriMatchType? = nil) -> VaultItem {
            VaultItem(id: "1", name: "Test", username: "user", password: "secret", notes: nil,
                      uris: [LoginUriView(uri: uri, match: match, uriChecksum: nil)], requiresMasterPassword: false)
        }
        XCTAssertTrue(DomainMatcher.matches(item("https://example.com/login"), services: ["example.com"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://example.com"), services: ["https://example.com.evil.test"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://example.com"), services: ["https://evil.test/example.com"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://example.com", match: .never), services: ["example.com"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://example.com/login", match: .exact), services: ["https://example.com/other"]))
    }

    func testHostMatchIncludesThePort() {
        func item(_ uri: String, match: UriMatchType? = .host) -> VaultItem {
            VaultItem(id: "1", name: "Test", username: "user", password: "secret", notes: nil,
                      uris: [LoginUriView(uri: uri, match: match, uriChecksum: nil)], requiresMasterPassword: false)
        }
        XCTAssertTrue(DomainMatcher.matches(item("https://example.com"), services: ["https://example.com/login"]))
        XCTAssertTrue(DomainMatcher.matches(item("https://example.com:443"), services: ["https://example.com"]))
        XCTAssertTrue(DomainMatcher.matches(item("https://example.com"), services: ["example.com"]))
        XCTAssertTrue(DomainMatcher.matches(item("https://example.com:8443"), services: ["https://example.com:8443/login"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://example.com:8443"), services: ["https://example.com/login"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://example.com"), services: ["https://example.com:8443/login"]))
        XCTAssertFalse(DomainMatcher.matches(item("https://example.com"), services: ["https://example.com:8443"], exactHostOnly: true))
        // Default (base-domain) and Exact matching keep their own rules.
        XCTAssertTrue(DomainMatcher.matches(item("https://example.com", match: nil), services: ["https://example.com:8443"]))
        XCTAssertTrue(DomainMatcher.matches(item("https://example.com:8443/a", match: .exact), services: ["https://example.com:8443/a"]))
        // Password save uses the same exact-host rule.
        let save = PasswordSaveRequest(service: "https://example.com:8443", username: "user", password: "new")
        func login(_ uri: String) -> VaultItem {
            VaultItem(id: "1", name: "Test", username: "user", password: "secret", notes: nil,
                      uris: [LoginUriView(uri: uri, match: .host, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        }
        XCTAssertFalse(save.matches(login("https://example.com")))
        XCTAssertTrue(save.matches(login("https://example.com:8443")))
    }

    func testRejectsInsecureOrCredentialBearingServerURLs() {
        XCTAssertThrowsError(try VaultAPI(server: "http://vault.example.com"))
        XCTAssertThrowsError(try VaultAPI(server: "https://user:password@vault.example.com"))
        XCTAssertThrowsError(try VaultAPI(server: "https://vault.example.com?token=secret"))
        XCTAssertNoThrow(try VaultAPI(server: "https://vault.example.com"))
    }

    func testSharedContainerAndKeychainConfiguration() throws {
        let url = try VaultStorage.cacheURL()
        XCTAssertTrue(FileManager.default.fileExists(atPath: url.deletingLastPathComponent().path))
        let account = "test-" + UUID().uuidString
        defer { try? VaultKeychain.delete(account) }
        try VaultKeychain.save("public-test-token", account: account)
        XCTAssertEqual(try VaultKeychain.read(account), "public-test-token")
        try VaultKeychain.delete(account)
        XCTAssertNil(try VaultKeychain.read(account))
    }
}
