import XCTest
import CryptoKit
import AuthenticationServices
import BitwardenSdk
@testable import Vault
@testable import VaultCore

/// Mac-only passkey paths: system AutoFill, the desktop provider bridge and the Chrome web SDK.
@MainActor final class MacPasskeyTests: PasskeyUpdateFixture {
    func testLocalPasskeyOutcomeBridgeIsPrivateAndDeduplicatesProxyDelivery() async throws {
        let vault = try await openSession()
        let history = AccessHistory(defaults: nil)
        let bridge = NativePasskeySessionBridge(vault: vault, history: history)
        for operation in [NativePasskeyMessage.Operation.assertion, .registration] {
            for result in [NativePasskeyMessage.Outcome.allowed, .failed, .cancelled] {
                let id = UUID()
                let message = NativePasskeyMessage.outcome(id: id, operation: operation, result: result)
                let wire = try JSONEncoder().encode(message)
                let decoded = try JSONDecoder().decode(NativePasskeyMessage.self, from: wire)
                let response = await bridge.handle(decoded)
                XCTAssertEqual(response.value.id, id.uuidString)
                XCTAssertEqual(response.value.status, "ok")
                _ = await bridge.handle(decoded)
                XCTAssertEqual(history.entries.first?.client, .autofill)
                XCTAssertEqual(history.entries.first?.operation, operation == .assertion ? .passkeySignIn : .passkeyCreate)
                XCTAssertEqual(history.entries.first?.outcome.rawValue, result.rawValue)
                let encoded = try JSONEncoder().encode(history.entries)
                XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains(id.uuidString))
                for value in [request.rpID, request.userName, request.clientDataHash.base64EncodedString(), TEST_EMAIL, TEST_PASSWORD] {
                    XCTAssertNil(wire.range(of: Data(value.utf8)))
                    XCTAssertNil(encoded.range(of: Data(value.utf8)))
                }
            }
        }
        XCTAssertEqual(history.entries.count, 6)
        let id = UUID()
        let ceremony = NativePasskeyCeremony(creating: false, rpID: request.rpID, clientDataHash: request.clientDataHash)
        let response = await bridge.handle(.request(.init(id: id.uuidString, ceremony: ceremony, completing: true)))
        response.completed(true)
        _ = await bridge.handle(.outcome(id: id, operation: .assertion, result: .failed))
        XCTAssertEqual(history.entries.count, 7)
        XCTAssertEqual(history.entries.first?.outcome, .failed)
    }

    func testNoninteractiveMacAutoFillRequiresInteractionAndRequiredUVBypassesDesktop() {
        XCTAssertEqual(NativePasskeyPolicy.withoutInteraction.code, .userInteractionRequired)
        XCTAssertEqual(PasskeyVerification(.required), .required)
        XCTAssertEqual(PasskeyVerification(.preferred), .preferred)
        XCTAssertEqual(PasskeyVerification(.discouraged), .discouraged)
        XCTAssertTrue(NativePasskeyPolicy.canUseDesktop(.preferred))
        XCTAssertTrue(NativePasskeyPolicy.canUseDesktop(.discouraged))
        XCTAssertFalse(NativePasskeyPolicy.canUseDesktop(.required))
        for creating in [false, true] {
            let ceremony = NativePasskeyCeremony(creating: creating, rpID: request.rpID,
                clientDataHash: request.clientDataHash, userHandle: request.userHandle,
                algorithms: [-7], verification: .required)
            XCTAssertThrowsError(try ceremony.validate())
        }
    }

    func testNativeProviderReusesUnlockedSessionAndRevokesOffersOnLock() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = created.payload
        let vault = try await openSession()
        let broker = NativePasskeyProviderBroker(vault: vault)
        let ceremony = NativePasskeyCeremony(creating: false, rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [created.result.credentialId], userHandle: request.userHandle)
        let listed = await broker.handle(.init(ceremony: ceremony))
        XCTAssertEqual(listed.status, "ready")
        let candidate = try XCTUnwrap(listed.candidates?.first)
        let offered = vault.accessRevision
        let refreshed = await vault.sync()
        XCTAssertEqual(refreshed, .adopted)
        XCTAssertEqual(vault.accessRevision, offered)
        let signed = await broker.handle(.init(ceremony: ceremony, token: listed.token, selectedID: candidate.id, completing: true))
        XCTAssertEqual(signed.status, "ok")
        XCTAssertEqual(signed.credentialID, created.result.credentialId)
        XCTAssertEqual(try XCTUnwrap(signed.authenticatorData)[32] & 5, 1)
        let replay = await broker.handle(.init(ceremony: ceremony, token: listed.token, selectedID: candidate.id, completing: true))
        XCTAssertEqual(replay.status, "error")
        let pending = await broker.handle(.init(ceremony: ceremony))
        let authorized = try vault.passkeySessionAuthorization()
        let beforeLock = await authorized()
        XCTAssertTrue(beforeLock)
        vault.lock()
        let locked = await authorized()
        XCTAssertFalse(locked)
        let afterLock = await broker.handle(.init(ceremony: ceremony, token: pending.token, selectedID: candidate.id, completing: true))
        XCTAssertEqual(afterLock.status, "locked")
    }

    func testNativeRegistrationAuthenticatesThroughChromeWithGitHubShape() async throws {
        // The user registered with Apple's provider, then signed through Chrome.
        let hash = Data(repeating: 9, count: 32)
        let github = PasskeyRegistrationRequest(rpID: "github.com", userName: "public-github-user",
            userHandle: Data("12345678".utf8), clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [], freshlyVerified: true)
        let registration = try await PasskeyRegistration.prepare(client: sdk, request: github, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let challenge = BrowserPasskeyRequest.encode(hash)
        let allowedID = BrowserPasskeyRequest.encode(registration.result.credentialId)
        let assertion = try BrowserPasskeyRequest(url: "https://github.com/sessions/two-factor/webauthn",
            json: #"{"publicKey":{"rpId":"github.com","challenge":"\#(challenge)","allowCredentials":[{"type":"public-key","id":"\#(allowedID)"}],"userVerification":"required"}}"#, creating: false)
        let keys = try await Passkeys.read(client: sdk, cache: cache(registration.payload), request: assertion.selection, requireHash: false)
        let wire = try await assertion.assert(client: sdk, selected: XCTUnwrap(keys.first), freshlyVerified: true, authorized: { true })
        let result = try object(Data(wire.utf8))
        let body = try XCTUnwrap(result["response"] as? [String: Any])
        func bytes(_ name: String) throws -> Data { try XCTUnwrap(BrowserPasskeyRequest.decode(XCTUnwrap(body[name] as? String))) }
        let clientData = try bytes("clientDataJSON")
        let publicKeyBytes = [UInt8](registration.result.authenticatorData)
        let length = Int(publicKeyBytes[53]) * 256 + Int(publicKeyBytes[54])
        let cose = Array(publicKeyBytes.dropFirst(55 + length))
        XCTAssertEqual(cose.count, 77)
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data([4] + cose[10..<42] + cose[45..<77]))
        let authData = try bytes("authenticatorData")
        let signature = try P256.Signing.ECDSASignature(derRepresentation: bytes("signature"))
        XCTAssertTrue(publicKey.isValidSignature(signature, for: authData + Data(SHA256.hash(data: clientData))))
        XCTAssertEqual(authData.prefix(32), Data(SHA256.hash(data: Data("github.com".utf8))))
        XCTAssertEqual(authData[32] & 0x1d, registration.result.authenticatorData[32] & 0x1d)
        XCTAssertEqual(try bytes("userHandle"), github.userHandle)
        let clientObject = try object(clientData)
        XCTAssertEqual(clientObject["origin"] as? String, "https://github.com")
        XCTAssertEqual(clientObject["type"] as? String, "webauthn.get")
        XCTAssertEqual(clientObject["challenge"] as? String, challenge)
        XCTAssertEqual(result["id"] as? String, allowedID)
    }

    func testNativeProviderRejectsChangedChallengeExpiredOfferAndUnlistedDestination() async throws {
        let vault = try await openSession()
        let broker = NativePasskeyProviderBroker(vault: vault)
        let ceremony = NativePasskeyCeremony(creating: true, rpID: request.rpID, clientDataHash: request.clientDataHash,
            userHandle: request.userHandle, userName: request.userName, algorithms: [-7])
        let now = Date()
        let original = await broker.handle(.init(ceremony: ceremony), now: now)
        var changed = ceremony
        changed = .init(creating: true, rpID: ceremony.rpID, clientDataHash: Data(repeating: 8, count: 32),
            userHandle: ceremony.userHandle, userName: ceremony.userName, algorithms: [-7])
        let wrong = await broker.handle(.init(ceremony: changed, token: original.token, completing: true), now: now)
        XCTAssertEqual(wrong.status, "error")
        let expiring = await broker.handle(.init(ceremony: ceremony), now: now)
        let expired = await broker.handle(.init(ceremony: ceremony, token: expiring.token, completing: true), now: now.addingTimeInterval(121))
        XCTAssertEqual(expired.status, "error")
        let offered = await broker.handle(.init(ceremony: ceremony))
        let unlisted = await broker.handle(.init(ceremony: ceremony, token: offered.token,
            choice: .init(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: UUID().uuidString, revisionDate: revision)), completing: true))
        XCTAssertEqual(unlisted.status, "error")
        XCTAssertEqual(puts, 0)
        let selected = await broker.handle(.init(ceremony: ceremony))
        let destination = try XCTUnwrap(selected.destinations?.first)
        let saved = await broker.handle(.init(ceremony: ceremony, token: selected.token,
            choice: destination.choice, completing: true))
        XCTAssertEqual(saved.status, "ok")
        XCTAssertEqual(puts, 1)
        XCTAssertEqual(vault.items.count, 1)
    }

    func testNativeProviderCannotSaveToVisibleReadOnlyDestination() async throws {
        var record = try object(raw)
        record["edit"] = false
        raw = try data(record)
        let vault = try await openSession()
        let broker = NativePasskeyProviderBroker(vault: vault)
        let ceremony = NativePasskeyCeremony(creating: true, rpID: request.rpID, clientDataHash: request.clientDataHash,
            userHandle: request.userHandle, userName: request.userName, algorithms: [-7])
        let offered = await broker.handle(.init(ceremony: ceremony))
        let destination = try XCTUnwrap(offered.destinations?.first)
        XCTAssertFalse(destination.canSave)
        XCTAssertNotNil(destination.unavailableReason)
        XCTAssertNil(PasskeyDestination.suggestedID(in: offered.destinations ?? []))
        let blocked = await broker.handle(.init(ceremony: ceremony, token: offered.token,
            choice: destination.choice, completing: true))
        XCTAssertEqual(blocked.status, "error")
        XCTAssertEqual(puts, 0)
    }

    func testBrowserAssertionReloadsCredentialAndRejectsChangedOffers() async throws {
        let original = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        let replacement = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        let web = try BrowserPasskeyRequest(url: "https://example.com/login", json:
            #"{"publicKey":{"rpId":"example.com","challenge":"\#(BrowserPasskeyRequest.encode(request.clientDataHash))"}}"#, creating: false)
        raw = original.payload
        let vault = try await openSession()
        for change in ["unchanged", "remove", "replace", "archive", "reprompt", "revision"] {
            disk = try cache(original.payload)
            let offered = try await vault.browserPasskeys(web)
            let selected = try XCTUnwrap(offered.keys.first)
            let revision = offered.revision
            var cipher = try object(original.payload)
            switch change {
            case "remove":
                let current = try XCTUnwrap(disk)
                var root = try object(current.sync)
                root["ciphers"] = []
                disk = EncryptedVault(version: current.version, server: current.server, email: current.email,
                    kdf: current.kdf, encryptedKey: current.encryptedKey, encryptedPrivateKey: current.encryptedPrivateKey,
                    sync: try data(root), syncedAt: .now)
            case "replace": cipher = try object(replacement.payload)
            case "archive": cipher["archivedDate"] = "2026-10-12T01:00:00Z"
            case "reprompt": cipher["reprompt"] = 1
            case "revision": cipher["revisionDate"] = "2026-10-12T02:00:00Z"
            default: break
            }
            if change != "unchanged", change != "remove" { disk = try cache(data(cipher)) }
            do {
                _ = try await vault.assertBrowserPasskey(web, selected: selected, revision: revision,
                                                          freshlyVerified: true, verified: { true })
                XCTAssertTrue(["unchanged", "revision"].contains(change), change)
            } catch {
                XCTAssertFalse(["unchanged", "revision"].contains(change), "\(change): \(error)")
            }
        }
    }

    func testChromeRefreshesNewNativeRegistrationWithoutAnotherUnlockOrNetworkSync() async throws {
        let vault = try await openSession()
        let before = try XCTUnwrap(vault.cache)
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        disk = try cache(created.payload)
        let assertion = try BrowserPasskeyRequest(url: "https://example.com/login", json:
            #"{"publicKey":{"rpId":"example.com","challenge":"\#(BrowserPasskeyRequest.encode(request.clientDataHash))"}}"#, creating: false)
        let matches = try await vault.browserPasskeys(assertion).keys
        XCTAssertEqual(matches.map { $0.info.credentialId }, [created.result.credentialId])
        XCTAssertNotEqual(vault.cache?.sync, before.sync)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(puts, 0)
    }

    func testProviderCacheKeyChangeLocksAndRevokesSessionAuthorization() async throws {
        let vault = try await openSession()
        let authorized = try vault.passkeySessionAuthorization()
        let current = try XCTUnwrap(disk)
        var root = try object(current.sync)
        var profile = try XCTUnwrap(root["profile"] as? [String: Any])
        profile["key"] = "public-changed-account-key"; root["profile"] = profile
        disk = EncryptedVault(version: current.version, server: current.server, email: current.email, kdf: current.kdf,
            encryptedKey: current.encryptedKey, encryptedPrivateKey: current.encryptedPrivateKey,
            sync: try data(root), syncedAt: current.syncedAt.addingTimeInterval(1))
        do { try await vault.refreshProviderCache(); XCTFail("Changed account keys must lock") } catch {}
        XCTAssertFalse(vault.isUnlocked)
        let valid = await authorized(); XCTAssertFalse(valid)
        XCTAssertEqual(writes, 0)
    }

    func testProviderEnvelopeKeyChangeLocksEvenWhenSyncIsUnchanged() async throws {
        let vault = try await openSession()
        let authorized = try vault.passkeySessionAuthorization()
        let current = try XCTUnwrap(disk)
        disk = EncryptedVault(version: current.version, server: current.server, email: current.email, kdf: current.kdf,
            encryptedKey: "public-changed-envelope-key", encryptedPrivateKey: current.encryptedPrivateKey,
            sync: current.sync, syncedAt: current.syncedAt.addingTimeInterval(1))
        do { try await vault.refreshProviderCache(); XCTFail("Changed envelope keys must lock") } catch {}
        XCTAssertFalse(vault.isUnlocked)
        let valid = await authorized(); XCTAssertFalse(valid)
        XCTAssertEqual(writes, 0)
    }

    func testBrowserRegistrationUpgradesLegacyLoginBeforeAppending() async throws {
        raw = try data(legacyLogin())
        let before = try await sdk.vault().ciphers().decrypt(
            cipher: JSONDecoder().decode(EncryptedCipher.self, from: raw).sdkValue(includeHistory: true))
        let web = try BrowserPasskeyRequest(url: "https://example.com/settings", json: """
        {"publicKey":{"rp":{"id":"example.com","name":"Public"},"user":{"id":"\(BrowserPasskeyRequest.encode(request.userHandle))","name":"public-passkey-user","displayName":"Public"},"challenge":"\(BrowserPasskeyRequest.encode(request.clientDataHash))","pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"attestation":"none"}}
        """, creating: true)
        let vault = try await openSession()
        let result = await vault.registerPreparedPasskey(web.registration,
            choice: .init(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)),
            prepare: { client, existing, target, authorized in
                try await web.prepare(client: client, existing: existing, target: target, freshlyVerified: true, authorized: authorized)
            })
        XCTAssertNotNil(result, vault.error ?? "")
        guard let result else { return }
        XCTAssertNotNil(result.webResponse)
        XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1)
        let saved = try XCTUnwrap(disk?.response().ciphers.first)
        XCTAssertNotNil(saved.key)
        let after = try await sdk.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertEqual(after.name, before.name); XCTAssertEqual(after.notes, before.notes)
        XCTAssertEqual(after.login?.username, before.login?.username)
        XCTAssertEqual(after.login?.password, before.login?.password)
        XCTAssertEqual(after.login?.totp, before.login?.totp)
        XCTAssertEqual(after.login?.uris?.map(\.uri), before.login?.uris?.map(\.uri))
        XCTAssertEqual(after.fields, before.fields); XCTAssertEqual(after.passwordHistory, before.passwordHistory)
        XCTAssertEqual(saved.folderId, before.folderId); XCTAssertEqual(saved.favorite, before.favorite)
        let root = try object(XCTUnwrap(disk?.sync))
        let record = try XCTUnwrap((root["ciphers"] as? [[String: Any]])?.first)
        let credentials = try await keys(data(record))
        XCTAssertEqual(credentials.count, 1)
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [result.result.credentialId])
        _ = try await Passkeys.assert(client: sdk, selected: XCTUnwrap(credentials.first),
            request: assertion, stillAuthorized: { true })
        XCTAssertFalse(recovery.required)
    }

    func testBrowserSDKAppendProducesWebResponseAndPreservesLogin() async throws {
        let challenge = BrowserPasskeyRequest.encode(request.clientDataHash)
        let handle = BrowserPasskeyRequest.encode(request.userHandle)
        let json = """
        {"publicKey":{"rp":{"id":"example.com","name":"Public test"},"user":{"id":"\(handle)","name":"public-passkey-user","displayName":"Public"},"challenge":"\(challenge)","pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"attestation":"none"}}
        """
        let web = try BrowserPasskeyRequest(url: "https://example.com/settings", json: json, creating: true)
        let first = try await web.prepare(client: sdk, existing: [], target: PasskeySaveTarget(raw: raw), freshlyVerified: true, authorized: { true })
        let existing = try await keys(first.payload)
        let replaced = try await web.prepare(client: sdk, existing: existing, target: PasskeySaveTarget(raw: first.payload), freshlyVerified: true, authorized: { true })
        try assertPreserved(before: first.payload, after: replaced.payload)
        XCTAssertNotEqual(first.result.credentialId, replaced.result.credentialId)
        let response = try object(Data(XCTUnwrap(replaced.webResponse).utf8))
        XCTAssertEqual(response["rawId"] as? String, BrowserPasskeyRequest.encode(replaced.result.credentialId))
        XCTAssertNotNil(response["response"])
        let candidates = try await keys(replaced.payload)
        XCTAssertEqual(candidates.count, 2)
        for credential in candidates {
            let id = BrowserPasskeyRequest.encode(credential.info.credentialId)
            let assertionJSON = "{\"publicKey\":{\"rpId\":\"example.com\",\"challenge\":\"\(challenge)\",\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"\(id)\"}]}}"
            let assertion = try BrowserPasskeyRequest(url: "https://example.com/login", json: assertionJSON, creating: false)
            let result = try await assertion.assert(client: sdk, selected: credential, freshlyVerified: true, authorized: { true })
            let resultObject = try object(Data(result.utf8))
            XCTAssertEqual(resultObject["rawId"] as? String, id)
            let other = try XCTUnwrap(candidates.first { $0.id != credential.id })
            do {
                _ = try await assertion.assert(client: sdk, selected: other, freshlyVerified: true, authorized: { true })
                XCTFail("Browser must not return a credential outside allowCredentials")
            } catch {}
        }
    }

    func testPasskeyPublicSuffixesRejectedAndValidAncestorAccepted() throws {
        let challenge = BrowserPasskeyRequest.encode(Data(repeating: 7, count: 32))
        for suffix in ["co.uk", "github.io", "com"] {
            let json = "{\"publicKey\":{\"rpId\":\"\(suffix)\",\"challenge\":\"\(challenge)\"}}"
            XCTAssertThrowsError(try BrowserPasskeyRequest(url: "https://tenant." + suffix, json: json, creating: false))
        }
        for rp in ["example.com", "login.example.com"] {
            let json = "{\"publicKey\":{\"rpId\":\"\(rp)\",\"challenge\":\"\(challenge)\"}}"
            XCTAssertNoThrow(try BrowserPasskeyRequest(url: "https://login.example.com", json: json, creating: false))
        }
    }

    func testNativeFramingAccepts64KiB() throws {
        let payload = Data(repeating: 65, count: ChromeFraming.limit)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try ChromeFraming.frame(payload).write(to: url)
        let handle = try FileHandle(forReadingFrom: url); defer { try? handle.close() }
        XCTAssertEqual(try ChromeFraming.read(from: handle), payload)
    }
}
