import XCTest
import CryptoKit
import AuthenticationServices
import BitwardenSdk
@testable import VaultCore

@MainActor final class PasskeyUpdateTests: PasskeyUpdateFixture {
    func testDesktopBrowserPasskeyCanBeReadAndUsedOnMac() async throws {
        try await checkDesktopBrowserPasskeyCanBeReadAndUsed()
    }

    func testSDKRequiresFreshVerificationForBothPasskeyOperations() async throws {
        for preference in [PasskeyVerification.discouraged, .preferred, .required] {
            for fresh in [false, true] {
                var registration = request
                registration.verification = preference
                registration.freshlyVerified = fresh
                let denied = preference == .required && !fresh
                let expected: UInt8 = fresh ? 0x05 : 0x01
                let created: PreparedPasskey
                do {
                    created = try await PasskeyRegistration.prepare(client: sdk, request: registration, existing: [], authorized: { true })
                    XCTAssertFalse(denied)
                    XCTAssertEqual(created.result.authenticatorData[32] & 5, expected, preference.rawValue)
                } catch {
                    guard denied else { throw error }
                    created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { true })
                }
                let keys = try await keys(created.payload)
                let selected = try XCTUnwrap(keys.first)
                let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
                    allowedIDs: [selected.info.credentialId], verification: preference, freshlyVerified: fresh)
                do {
                    let result = try await Passkeys.assert(client: sdk, selected: selected, request: assertion, stillAuthorized: { true })
                    XCTAssertFalse(denied)
                    XCTAssertEqual(result.authenticatorData[32] & 5, expected, preference.rawValue)
                } catch { if !denied { throw error } }
            }
        }
    }

    func testRegistrationCredentialFilterTreatsEmptyIDsAsUnrestricted() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let existing = try await keys(created.payload)
        let key = try XCTUnwrap(existing.first)
        let callback = RegistrationCallbacks(view: key.cipher, existing: existing, authorized: { true })
        let filters: [[Data]?] = [nil, [], [key.info.credentialId]]
        for ids in filters {
            let found = try await callback.findCredentials(ids: ids, ripId: request.rpID, userHandle: request.userHandle)
            XCTAssertEqual(found.count, 1)
        }
        let wrongID = try await callback.findCredentials(ids: [Data([99])], ripId: request.rpID, userHandle: request.userHandle)
        let wrongRP = try await callback.findCredentials(ids: [], ripId: "wrong.example", userHandle: nil)
        let wrongUser = try await callback.findCredentials(ids: [], ripId: request.rpID, userHandle: Data([99]))
        XCTAssertTrue(wrongID.isEmpty); XCTAssertTrue(wrongRP.isEmpty); XCTAssertTrue(wrongUser.isEmpty)
        let locked = RegistrationCallbacks(view: key.cipher, existing: existing, authorized: { false })
        do { _ = try await locked.findCredentials(ids: [], ripId: request.rpID, userHandle: nil); XCTFail("Locked callback must reject access") } catch {}
    }

    func testSDKAppendsPasskeysPreservingEveryOtherEncryptedField() async throws {
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        try assertPreserved(before: raw, after: added.payload)
        let existing = try await keys(added.payload)
        XCTAssertEqual(existing.count, 1)
        let replaced = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: existing, target: PasskeySaveTarget(raw: added.payload), authorized: { true })
        try assertPreserved(before: added.payload, after: replaced.payload)
        XCTAssertNotEqual(added.result.credentialId, replaced.result.credentialId)
        let newKeys = try await keys(replaced.payload)
        XCTAssertEqual(newKeys.count, 2)
        XCTAssertEqual(Set(newKeys.map { $0.info.credentialId }), Set([added.result.credentialId, replaced.result.credentialId]))
        let signed = try await Passkeys.assert(client: sdk, selected: try XCTUnwrap(newKeys.first { $0.info.credentialId == replaced.result.credentialId }), request: PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [replaced.result.credentialId]), stillAuthorized: { true })
        XCTAssertFalse(signed.signature.isEmpty)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: replaced.payload)
        let view = try await sdk.vault().ciphers().decrypt(cipher: cipher.sdkValue(includeHistory: true))
        XCTAssertEqual(view.login?.username, "different-login-username"); XCTAssertEqual(view.login?.password, "public-preserved-password")
        XCTAssertEqual(view.login?.totp, "JBSWY3DPEHPK3PXP"); XCTAssertEqual(view.notes, "public-preserved-notes")
        XCTAssertEqual(view.fields?.first?.value, "public-preserved-field"); XCTAssertEqual(view.passwordHistory?.count, 1)
        XCTAssertFalse(String(decoding: replaced.payload, as: UTF8.self).contains("public-preserved-password"))
    }

    func testAppendHonorsWebsiteExclusionsAcrossEntries() async throws {
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let existing = try await keys(added.payload)
        let excluded = PasskeyRegistrationRequest(rpID: request.rpID, userName: request.userName, userHandle: request.userHandle,
            clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [added.result.credentialId])
        do {
            _ = try await PasskeyRegistration.prepare(client: sdk, request: excluded, existing: existing, target: PasskeySaveTarget(raw: added.payload), authorized: { true })
            XCTFail("Consent cannot override exclusions")
        } catch {}
        // Same account can keep multiple independently registered credentials.
        let separate = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: existing, authorized: { true })
        XCTAssertNotEqual(separate.result.credentialId, added.result.credentialId)
    }

    func testRestrictedTargetsAndTamperedResponseAreRejected() async throws {
        for (key, value) in [("organizationId", UUID().uuidString as Any), ("deletedDate", revision), ("archivedDate", revision), ("reprompt", 1), ("viewPassword", false), ("edit", false), ("key", NSNull()), ("partialData", "opaque")] {
            var modified = try object(raw); modified[key] = value
            XCTAssertThrowsError(try PasskeyRegistration.validateTarget(data(modified)), key)
        }
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        var dropped = try object(added.payload); dropped.removeValue(forKey: "notes")
        XCTAssertThrowsError(try EntryProperties.verify(saved: data(dropped), payload: added.payload))
    }

    func testDestinationSelectionAndPublicAppendLayout() async throws {
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = added.payload
        let vault = try await openSession()
        let matching = PasskeyRegistrationRequest(rpID: request.rpID, userName: "different-login-username", userHandle: request.userHandle,
            clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [])
        let choices = PasskeyDestination.list(vault: vault, request: matching)
        XCTAssertEqual(choices.count, 1); XCTAssertTrue(choices[0].preferred); XCTAssertTrue(choices[0].hasPasskey)
        XCTAssertEqual(choices[0].revision, revision)
        XCTAssertFalse(PasskeyDestination.list(vault: vault, request: request)[0].preferred)
        vault.lock(); XCTAssertTrue(PasskeyDestination.list(vault: vault, request: matching).isEmpty)
    }

    func testRegistrationMatchesSavedSubdomainsWithoutCrossingBoundaries() {
        func item(_ url: String, _ rule: UriMatchType = .host) -> VaultItem {
            VaultItem(id: "fixture", name: "Plumtree", username: nil, password: nil, notes: nil,
                uris: [LoginUriView(uri: url, match: rule, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        }
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://account.plumtree.test/login"), rpID: "plumtree.test"))
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://account.plumtree.example/login"), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://plumtree.test"), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://plumtree.example.evil.test"), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://other.github.io"), rpID: "github.io"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://account.plumtree.example", .never), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("http://account.plumtree.example"), rpID: "plumtree.example"))
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://quillpad.example/login"), rpID: "quillpad.example"))
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://accounts.quillpad.example/login"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://quillpad.example.evil.example"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("http://quillpad.example/login"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://quillpad.test/login"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://quillpad.example/login", .exact), rpID: "quillpad.example"))
    }

    func testQuillpadSuggestionAndAlternativeChooserDiscoverPersonalLogins() async throws {
        func record(_ name: String, _ username: String, _ website: String) async throws -> [String: Any] {
            var draft = LoginDraft(); draft.name = name; draft.username = username; draft.websites = website
            var cipher = try object(await LoginDraft.payload(raw: nil, draft: draft, client: sdk))
            cipher["id"] = UUID().uuidString; cipher["revisionDate"] = revision
            return cipher
        }
        let matching = try await record("Quillpad", "public.alex@example.com", "https://accounts.quillpad.example/login")
        let otherAccount = try await record("Quillpad other account", "other@example.com", "https://quillpad.example")
        let differentSite = try await record("Public unrelated login", "public.alex@example.com", "https://example.org")
        let older = try legacyLogin(id: UUID().uuidString, name: "Quillpad older login",
                                    website: "https://quillpad.example")
        var unsupported = try legacyLogin(id: UUID().uuidString, name: "Quillpad with attachment",
                                          website: "https://quillpad.example")
        unsupported["attachments"] = [["id": "public-attachment"]]
        let vault = try await openSession()
        let stored = try cache(raw)
        vault.cache = EncryptedVault(version: stored.version, server: stored.server, email: stored.email, kdf: stored.kdf,
            encryptedKey: stored.encryptedKey, encryptedPrivateKey: stored.encryptedPrivateKey,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"],
                "ciphers": [matching, otherAccount, differentSite, older, unsupported]]), syncedAt: .now)
        disk = vault.cache
        vault.items = try await VaultReader.read(client: sdk, response: XCTUnwrap(vault.cache).response(), scope: .fullVault).items
        let request = PasskeyRegistrationRequest(rpID: "quillpad.example", userName: "public.alex@example.com",
            userHandle: Data("public-quillpad".utf8), clientDataHash: self.request.clientDataHash,
            algorithms: [-7], excludedIDs: [])
        let choices = PasskeyDestination.list(vault: vault, request: request)
        XCTAssertEqual(choices.count, 5)
        XCTAssertEqual(PasskeyDestination.suggestedID(in: choices), matching["id"] as? String)
        XCTAssertTrue(choices.first { $0.id == matching["id"] as? String }?.preferred == true)
        XCTAssertTrue(choices.first { $0.id == otherAccount["id"] as? String }?.matchesWebsite == true)
        XCTAssertTrue(choices.first { $0.id == differentSite["id"] as? String }?.canSave == true)
        XCTAssertFalse(choices.first { $0.id == differentSite["id"] as? String }?.matchesWebsite == true)
        XCTAssertTrue(choices.first { $0.id == older["id"] as? String }?.canSave == true)
        XCTAssertTrue(choices.first { $0.id == older["id"] as? String }?.matchesWebsite == true)
        XCTAssertFalse(choices.first { $0.id == unsupported["id"] as? String }?.canSave == true)
        XCTAssertNotNil(choices.first { $0.id == unsupported["id"] as? String }?.unavailableReason)
        XCTAssertNil(PasskeyDestination.suggestedID(in: choices.filter {
            $0.id == unsupported["id"] as? String || $0.id == differentSite["id"] as? String
        }))
    }

    func testGitHubDestinationDomainRulesAndTwoAccounts() async throws {
        var records: [[String: Any]] = []
        for (index, website) in ["https://github.com", "https://www.github.com", "https://github.com/login?return_to=settings"].enumerated() {
            var draft = LoginDraft(); draft.name = "GitHub \(index)"; draft.username = "password-email@example.com"
            draft.websites = website
            var record = try object(await LoginDraft.payload(raw: nil, draft: draft, client: sdk))
            record["id"] = UUID().uuidString; record["revisionDate"] = revision
            records.append(record)
        }
        let vault = try await openSession()
        let stored = try cache(raw)
        vault.cache = EncryptedVault(version: stored.version, server: stored.server, email: stored.email, kdf: stored.kdf,
            encryptedKey: stored.encryptedKey, encryptedPrivateKey: stored.encryptedPrivateKey,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": records]), syncedAt: .now)
        disk = vault.cache
        vault.items = try await VaultReader.read(client: sdk, response: XCTUnwrap(vault.cache).response(), scope: .fullVault).items
        let github = PasskeyRegistrationRequest(rpID: "github.com", userName: "github-handle", userHandle: request.userHandle,
            clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [])
        let choices = PasskeyDestination.list(vault: vault, request: github)
        XCTAssertEqual(choices.filter(\.matchesWebsite).count, 3)
        XCTAssertEqual(PasskeyDestination.suggestedID(in: choices), choices.first?.id)
        XCTAssertFalse(choices.contains(where: \.preferred)) // Different username must still preselect a login.
        let two = Array(choices.prefix(2))
        XCTAssertEqual(PasskeyDestination.suggestedID(in: two), two[0].id)
        for site in ["https://github.com.evil.example", "https://other.github.io", "http://github.com"] {
            let item = VaultItem(id: "public", name: "Public", username: nil, password: nil, notes: nil,
                uris: [LoginUriView(uri: site, match: .domain, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
            XCTAssertFalse(DomainMatcher.matches(item, services: ["https://github.com"]))
        }
    }

    func testAssertionsAcrossDuplicateEntriesAndMultipleCredentialsVerifyCryptographically() async throws {
        let first = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let second = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: keys(first.payload), target: PasskeySaveTarget(raw: first.payload), authorized: { true })
        let third = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: keys(second.payload), authorized: { true })
        let stored = try cache(raw)
        let duplicateCache = EncryptedVault(version: stored.version, server: stored.server, email: stored.email, kdf: stored.kdf,
            encryptedKey: stored.encryptedKey, encryptedPrivateKey: stored.encryptedPrivateKey,
            sync: try data(["ciphers": [object(second.payload), object(third.payload)]]), syncedAt: .now)
        let discover = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [])
        let all = try await Passkeys.read(client: sdk, cache: duplicateCache, request: discover)
        XCTAssertEqual(all.count, 3)
        XCTAssertEqual(Set(all.map(\.id)).count, 3)
        for registration in [first, second, third] {
            let allowed = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [registration.result.credentialId])
            let candidates = try await Passkeys.read(client: sdk, cache: duplicateCache, request: allowed)
            XCTAssertEqual(candidates.count, 1)
            let signed = try await Passkeys.assert(client: sdk, selected: XCTUnwrap(candidates.first), request: allowed, stillAuthorized: { true })
            try verifySignature(registration: registration.result, assertion: signed)
        }
        for invalid in [PasskeyRequest(rpID: "evil.example.com", clientDataHash: request.clientDataHash, allowedIDs: []),
                        PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [Data([255])])] {
            let none = try await Passkeys.read(client: sdk, cache: duplicateCache, request: invalid)
            XCTAssertTrue(none.isEmpty)
            do {
                _ = try await Passkeys.assert(client: sdk, selected: all[0], request: invalid, stillAuthorized: { true })
                XCTFail("Wrong RP or allowed ID must never sign")
            } catch {}
        }
        let before = (try object(first.payload)["login"] as! [String: Any])["fido2Credentials"] as! [[String: Any]]
        let after = (try object(second.payload)["login"] as! [String: Any])["fido2Credentials"] as! [[String: Any]]
        XCTAssertTrue(NSDictionary(dictionary: before[0]).isEqual(to: after[0]))
        // A response that drops an old key must not complete registration.
        do {
            try await PasskeyRegistration.verify(raw: first.payload, client: sdk, request: request,
                credentialID: first.result.credentialId, expectedPayload: second.payload, preservesLogin: true)
            XCTFail("Dropped credential must fail verification")
        } catch {}
    }

    func testMalformedSiblingDoesNotHideAllowedCredential() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { true })
        var record = try object(created.payload)
        var login = record["login"] as! [String: Any]
        let credentials = login["fido2Credentials"] as! [[String: Any]]
        login["fido2Credentials"] = ["public-invalid-fixture", ["credentialId": "public-invalid-fixture"]] as [Any] + credentials
        record["login"] = login
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [created.result.credentialId])
        let matches = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion)
        XCTAssertEqual(matches.count, 1)
        do {
            _ = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion, registrationCheck: true)
            XCTFail("Registration must fail closed if exclusions cannot be checked")
        } catch {}
        login["fido2Credentials"] = "public-invalid-list"
        record["login"] = login
        do {
            _ = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion, registrationCheck: true)
            XCTFail("Malformed active list must fail closed")
        } catch {}
        record["deletedDate"] = revision
        let deleted = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion, registrationCheck: true)
        XCTAssertTrue(deleted.isEmpty) // Trash must not block a new registration.

    }

    func testTrashedPasskeyIsExcludedAndRestoredCredentialStillSigns() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { true })
        var record = try object(created.payload)
        record["deletedDate"] = revision
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [created.result.credentialId])
        let hidden = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion)
        XCTAssertTrue(hidden.isEmpty)
        record["deletedDate"] = NSNull()
        let restored = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion)
        XCTAssertEqual(restored.count, 1)
        let signed = try await Passkeys.assert(client: sdk, selected: XCTUnwrap(restored.first), request: assertion, stillAuthorized: { true })
        try verifySignature(registration: created.result, assertion: signed)
    }

    func testOutstandingRecoveryBlocksUnlockedProvidersAndSafariUntilReconciled() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = created.payload
        let probe = RecoveryProbe()
        recovery = probe.observing(recovery)
        let desktop = try await openSession()
        let snapshot = try XCTUnwrap(disk)
        func provider(_ scope: VaultReadScope) -> VaultSession {
            VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, readScope: scope,
                recovery: recovery, apiFactory: { try VaultAPI(server: $0, protocolClasses: [PasskeyUpdateProtocol.self]) },
                loadCache: { self.disk }, persistCache: { self.disk = $0; self.writes += 1 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        }
        let native = provider(.autoFill(recordID: nil)), safari = provider(.browser)
        let receiver = provider(.autoFill(recordID: nil))
        await native.unlockFixture()
        await safari.unlockFixture()
        defer { native.lock(); safari.lock(); receiver.lock() }
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [created.result.credentialId], freshlyVerified: true)
        await native.loadPasskeys(for: assertion)
        let selected = try XCTUnwrap(native.passkeys.first)
        let site = "https://example.com"
        let broker = SafariCredentialBroker(vault: safari)
        func offer(_ mode: String) async throws -> SafariFillRequest {
            var selection = SafariFillRequest(id: UUID().uuidString, action: "list", url: site, tab: 1,
                document: UUID().uuidString, mode: mode)
            let list = await broker.handle(selection)
            XCTAssertEqual(list.suggestions?.first?.id, itemID)
            selection.action = "select"; selection.itemID = itemID; selection.token = try XCTUnwrap(list.token)
            return selection
        }
        for denied in [true, false] {
            let receipt = try XCTUnwrap(desktop.providerReceipt())
            XCTAssertTrue(receiver.acceptsProviderReceipt(receipt))
            let login = try await offer("login"), otp = try await offer("code")
            if denied { probe.denied.withLock { $0 = true } }
            else { try VaultWriteRecovery(directory: directory).mark() }
            XCTAssertTrue(recovery.required)
            XCTAssertFalse(desktop.canReleaseCredentials())
            XCTAssertFalse(native.canReleaseCredentials())
            XCTAssertNil(native.autoFillLogin(id: itemID, services: [site]))
            XCTAssertNil(try native.verificationCode(itemID: itemID, at: .now))
            XCTAssertNil(desktop.providerReceipt())
            XCTAssertFalse(receiver.acceptsProviderReceipt(receipt))
            let refused = await native.assertPasskey(id: selected.id, request: assertion)
            XCTAssertNil(refused)
            for selection in [login, otp] {
                let result = await broker.handle(selection)
                XCTAssertNil(result.credential)
                XCTAssertEqual(result.status, "locked")
            }
            XCTAssertTrue(native.isUnlocked && desktop.isUnlocked && safari.isUnlocked)
            if denied {
                probe.denied.withLock { $0 = false }
            } else {
                // A separate online unlock confirms the same encrypted snapshot.
                PasskeyUpdateProtocol.handler = { request in
                    if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                    return (200, snapshot.sync)
                }
                await receiver.unlockFixture()
                XCTAssertTrue(receiver.isUnlocked, receiver.error ?? "")
                XCTAssertEqual(writes, 1)
            }
            XCTAssertFalse(recovery.required)
            XCTAssertTrue(receiver.acceptsProviderReceipt(receipt))
            XCTAssertEqual(native.autoFillLogin(id: itemID, services: [site])?.password, "public-preserved-password")
            XCTAssertNotNil(try native.verificationCode(itemID: itemID, at: .now))
            let signed = await native.assertPasskey(id: selected.id, request: assertion)
            XCTAssertNotNil(signed)
            for selection in [login, otp] {
                let stale = await broker.handle(selection)
                XCTAssertNil(stale.credential)
                let fresh = await broker.handle(try await offer(selection.mode))
                XCTAssertNotNil(fresh.credential)
            }
        }
    }

    func testRegistrationRejectsForeignRecoveryAndReleasesOnlyAfterItsOwnCommit() async throws {
        let probe = RecoveryProbe()
        recovery = probe.observing(recovery)
        let vault = try await openSession()
        let choice = PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision))
        let receipt = try XCTUnwrap(vault.providerReceipt())
        for denied in [true, false] {
            if denied { probe.denied.withLock { $0 = true } }
            else { try recovery.mark() }
            let blocked = await vault.registerPasskey(request, choice: choice)
            XCTAssertNil(blocked)
            XCTAssertEqual(puts, 0)
            XCTAssertEqual(writes, 0)
            XCTAssertTrue(recovery.required)
            probe.denied.withLock { $0 = false }
        }
        try recovery.clear()
        onPut = { [unowned self, unowned vault] in
            XCTAssertTrue(self.recovery.required)
            XCTAssertFalse(vault.canReleaseCredentials())
            XCTAssertFalse(vault.acceptsProviderReceipt(receipt))
            XCTAssertNil(vault.providerReceipt())
            XCTAssertEqual(self.writes, 0)
        }
        let result = await vault.registerPasskey(request, choice: choice)
        XCTAssertNotNil(result, vault.error ?? "")
        XCTAssertEqual(puts, 1)
        XCTAssertEqual(writes, 1)
        XCTAssertFalse(recovery.required)
        XCTAssertFalse(vault.acceptsProviderReceipt(receipt))
        XCTAssertTrue(vault.acceptsProviderReceipt(vault.providerReceipt()))
    }

    func testSessionUpdatesInsteadOfCreatingAndVerifiesCacheBeforeCompletion() async throws {
        let vault = try await openSession()
        let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
        XCTAssertNotNil(result, vault.error ?? ""); XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1)
        XCTAssertFalse(recovery.required); XCTAssertFalse(vault.registrationNeedsReview)
        XCTAssertEqual(vault.items.count, 1); XCTAssertEqual(vault.items.first?.password, "public-preserved-password")
        XCTAssertEqual(try disk?.response().ciphers.first?.id, itemID)
    }

    func testRegistrationUpgradesSupportedLegacyLoginAndPreservesEveryMappedValue() async throws {
        raw = try data(legacyLogin())
        let before = try await sdk.vault().ciphers().decrypt(
            cipher: JSONDecoder().decode(EncryptedCipher.self, from: raw).sdkValue(includeHistory: true))
        let vault = try await openSession()
        let destination = try XCTUnwrap(PasskeyDestination.list(vault: vault, request: request).first)
        XCTAssertTrue(destination.canSave)
        let result = await vault.registerPasskey(request, choice: destination.choice)
        XCTAssertNotNil(result, vault.error ?? "")
        XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1)
        let saved = try XCTUnwrap(disk?.response().ciphers.first)
        XCTAssertNotNil(saved.key)
        let after = try await sdk.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertEqual(after.name, before.name)
        XCTAssertEqual(after.notes, before.notes)
        XCTAssertEqual(after.login?.username, before.login?.username)
        XCTAssertEqual(after.login?.password, before.login?.password)
        XCTAssertEqual(after.login?.totp, before.login?.totp)
        XCTAssertEqual(after.login?.uris?.map(\.uri), before.login?.uris?.map(\.uri))
        XCTAssertEqual(after.fields, before.fields)
        XCTAssertEqual(after.passwordHistory, before.passwordHistory)
        XCTAssertEqual(saved.folderId, "00000000-0000-0000-0000-000000000092")
        XCTAssertEqual(saved.favorite, true)
        let stored = try object(XCTUnwrap(disk?.sync))
        let storedCipher = try XCTUnwrap((stored["ciphers"] as? [[String: Any]])?.first)
        let savedKeys = try await keys(data(storedCipher))
        XCTAssertEqual(savedKeys.count, 1)
        XCTAssertFalse(recovery.required)
    }

    func testRegistrationRefusesLegacyAttachmentBeforeServerWrite() async throws {
        var record = try legacyLogin()
        record["attachments"] = [["id": "public-attachment"]]
        raw = try data(record)
        XCTAssertThrowsError(try PasskeyRegistration.validateTarget(raw))
        XCTAssertFalse(LoginDraft.canUpgradeLegacy(raw))
        let vault = try await openSession()
        let choice = PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision))
        let result = await vault.registerPasskey(request, choice: choice)
        XCTAssertNil(result)
        XCTAssertEqual(puts, 0); XCTAssertEqual(writes, 0)
        XCTAssertFalse(recovery.required)
    }

    func testSessionAppendsToTheSelectedExistingLogin() async throws {
        let old = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = old.payload
        let vault = try await openSession()
        let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
        XCTAssertNotNil(result, vault.error ?? ""); XCTAssertNotEqual(result?.credentialId, old.result.credentialId)
        XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1); XCTAssertEqual(vault.items.count, 1)
        let root = try object(XCTUnwrap(disk?.sync))
        let saved = try data(XCTUnwrap((root["ciphers"] as? [[String: Any]])?.first))
        let savedKeys = try await keys(saved)
        XCTAssertEqual(savedKeys.count, 2)
        XCTAssertEqual(Set(savedKeys.map { $0.info.credentialId }), Set([old.result.credentialId, try XCTUnwrap(result?.credentialId)]))
        XCTAssertFalse(recovery.required)
    }

    func testRegistrationRejectsChangedSecretWithSameServerRevision() async throws {
        let vault = try await openSession()
        let choice = try XCTUnwrap(PasskeyDestination.list(vault: vault, request: request).first?.choice)
        var row = try object(raw)
        var login = try XCTUnwrap(row["login"] as? [String: Any])
        login["password"] = row["name"]
        row["login"] = login
        raw = try data(row)
        let result = await vault.registerPasskey(request, choice: choice)
        XCTAssertNil(result)
        XCTAssertEqual(puts, 0)
        XCTAssertFalse(recovery.required)
    }

    func testSessionRejectsStaleChoiceBeforeWriting() async throws {
        for preflight in [false, true] {
            let vault = try await openSession(); staleSync = !preflight; stalePreflight = preflight
            let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
            XCTAssertNil(result); XCTAssertEqual(puts, 0); XCTAssertFalse(recovery.required)
            vault.lock()
        }
    }

    func testUncertainWriteTamperLockAndPersistenceFailureNeverCompleteRegistration() async throws {
        for failure in 0..<4 {
            lostResponse = failure == 0; tamperResponse = failure == 1; lockOnWrite = failure == 2; failPersistence = failure == 3
            let vault = try await openSession(); let before = disk?.sync
            let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
            XCTAssertNil(result); XCTAssertTrue(recovery.required); XCTAssertEqual(writes, 0); XCTAssertEqual(disk?.sync, before)
            XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty)
            XCTAssertTrue(vault.registrationNeedsReview)
            let again = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
            XCTAssertNil(again); XCTAssertEqual(puts, failure + 1)
            vault.lock(); try recovery.clear()
        }
    }
}
