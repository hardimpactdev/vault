import XCTest
import CryptoKit
import SwiftUI
import AppKit
import BitwardenSdk
@testable import Vault
@testable import VaultCore

final class MacSDKTests: XCTestCase {
    @MainActor func testMacLayoutWithPublicFixture() throws {
        let vault = isolatedVaultSession()
        vault.items = [VaultItem(id: "public-demo", name: "Example account", username: "demo@example.com",
            password: "public-fixture-password", notes: "Public preview data", uris: [], requiresMasterPassword: false, isLogin: true)]
        vault.cache = nil
        vault.isUnlocked = true
        for selection: String? in [nil, "public-demo"] {
        let controller = NSHostingController(rootView: MacContentView(vault: vault, selection: selection).environment(\.scenePhase, .active).unredacted())
        let host = controller.view
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1060, height: 740), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.contentViewController = controller
        window.setContentSize(NSSize(width: 1060, height: 740))
        window.makeKeyAndOrderFront(nil)
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        let data = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
        let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.png")
        attachment.name = selection == nil ? "macOS overview public fixture" : "macOS detail public fixture"; attachment.lifetime = .keepAlways
        add(attachment)
        window.orderOut(nil)
        }
    }

    func testMacProtectedKeychainRoundTrip() throws {
        let account = "public-test-" + UUID().uuidString
        defer { try? VaultKeychain.delete(account) }
        try VaultKeychain.save("public-fixture", account: account)
        XCTAssertEqual(try VaultKeychain.read(account), "public-fixture")
        try VaultKeychain.delete(account)
        XCTAssertNil(try VaultKeychain.read(account))
    }

    @MainActor func testBrowserSDKWebPasskeyRoundTrip() async throws {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(
                password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf,
                    masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        let challenge = BrowserPasskeyRequest.encode(Data(repeating: 7, count: 32))
        let registration = """
        {"publicKey":{"rp":{"id":"example.com","name":"Public fixture"},"user":{"id":"cHVibGlj","name":"public@example.com","displayName":"Public"},"challenge":"\(challenge)","pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"},"attestation":"none"}}
        """
        let web = try BrowserPasskeyRequest(url: "https://example.com/settings", json: registration, creating: true)
        let prepared = try await web.prepare(client: client, existing: [], freshlyVerified: true, authorized: { true })
        let response = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(XCTUnwrap(prepared.webResponse).utf8)) as? [String: Any])
        XCTAssertEqual(response["id"] as? String, BrowserPasskeyRequest.encode(prepared.result.credentialId))
        let body = try XCTUnwrap(response["response"] as? [String: Any])
        let clientData = try XCTUnwrap(BrowserPasskeyRequest.decode(try XCTUnwrap(body["clientDataJSON"] as? String)))
        let clientObject = try XCTUnwrap(try JSONSerialization.jsonObject(with: clientData) as? [String: Any])
        XCTAssertEqual(clientObject["origin"] as? String, "https://example.com")
        XCTAssertEqual(clientObject["type"] as? String, "webauthn.create")
        XCTAssertEqual(clientObject["challenge"] as? String, challenge)
        XCTAssertNil(clientObject["androidPackageName"])
        let cipherObject = try JSONSerialization.jsonObject(with: prepared.payload)
        let cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [cipherObject]]), syncedAt: .now)
        let assertion = try BrowserPasskeyRequest(url: "https://example.com/login",
            json: "{\"publicKey\":{\"rpId\":\"example.com\",\"challenge\":\"\(challenge)\",\"userVerification\":\"required\"}}", creating: false)
        let candidates = try await Passkeys.read(client: client, cache: cache, request: assertion.selection, requireHash: false)
        let selected = try XCTUnwrap(candidates.first)
        let signed = try await assertion.assert(client: client, selected: selected, freshlyVerified: true, authorized: { true })
        let signedObject = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(signed.utf8)) as? [String: Any])
        XCTAssertEqual(signedObject["rawId"] as? String, response["rawId"] as? String)
        XCTAssertEqual(signedObject["id"] as? String, signedObject["rawId"] as? String)
        let assertionBody = try XCTUnwrap(signedObject["response"] as? [String: Any])
        func bytes(_ source: [String: Any], _ key: String) throws -> Data {
            try XCTUnwrap(BrowserPasskeyRequest.decode(XCTUnwrap(source[key] as? String)))
        }
        let publicKey = try P256.Signing.PublicKey(derRepresentation: bytes(body, "publicKey"))
        let authData = try bytes(assertionBody, "authenticatorData")
        let signature = try P256.Signing.ECDSASignature(derRepresentation: bytes(assertionBody, "signature"))
        let signedClientData = try bytes(assertionBody, "clientDataJSON")
        XCTAssertTrue(publicKey.isValidSignature(signature, for: authData + Data(SHA256.hash(data: signedClientData))))
        XCTAssertEqual(authData.prefix(32), Data(SHA256.hash(data: Data("example.com".utf8))))
        XCTAssertEqual(authData[32] & 0x05, 0x05) // UP and UV
        XCTAssertEqual(authData[32] & 0x18, 0x18) // synced credential: BE and BS
        XCTAssertEqual(authData[33..<37], Data(repeating: 0, count: 4))
        XCTAssertEqual(try bytes(assertionBody, "userHandle"), Data("public".utf8))
        let getClient = try XCTUnwrap(JSONSerialization.jsonObject(with: signedClientData) as? [String: Any])
        XCTAssertEqual(getClient["origin"] as? String, "https://example.com")
        XCTAssertEqual(getClient["type"] as? String, "webauthn.get")
        XCTAssertEqual(getClient["challenge"] as? String, challenge)

        // A native selection alone sets UP. Verify the SDK's actual signed bytes,
        // including both spellings of userVerification in the web options.
        for uv in ["discouraged", "preferred", "required", "omitted"] {
            let option = uv == "omitted" ? "" : #","userVerification":"\#(uv)""#
            func options(_ json: String) -> String {
                json.replacingOccurrences(of: #","userVerification":"required""#, with: option)
            }
            let creation = try BrowserPasskeyRequest(url: web.origin, json: options(registration), creating: true)
            let get = try BrowserPasskeyRequest(url: assertion.origin, json: options(assertion.json), creating: false)
            let expected = uv == "omitted" ? "preferred" : uv
            XCTAssertEqual(creation.verification.rawValue, expected)
            XCTAssertEqual(get.verification.rawValue, expected)
            for fresh in [false, true] {
                let allowed = fresh || uv != "required"
                do {
                    let result = try await creation.prepare(client: client, existing: [], freshlyVerified: fresh, authorized: { true })
                    XCTAssertTrue(allowed)
                    XCTAssertEqual(result.result.authenticatorData[32] & 5, fresh ? 5 : 1)
                } catch { if allowed { XCTFail("create UV=\(uv), fresh=\(fresh): \(error)") } }
                do {
                    let result = try await get.assert(client: client, selected: selected, freshlyVerified: fresh, authorized: { true })
                    XCTAssertTrue(allowed)
                    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(result.utf8)) as? [String: Any])
                    let body = try XCTUnwrap(json["response"] as? [String: Any])
                    let data = try bytes(body, "authenticatorData")
                    XCTAssertEqual(data[32] & 5, fresh ? 5 : 1)
                    let signature = try P256.Signing.ECDSASignature(derRepresentation: bytes(body, "signature"))
                    XCTAssertTrue(publicKey.isValidSignature(signature, for: data + Data(SHA256.hash(data: try bytes(body, "clientDataJSON")))))
                } catch { if allowed { XCTFail("get UV=\(uv), fresh=\(fresh): \(error)") } }
            }
        }

        // Explicit gets through the real framed bridge and SDK.
        let vault = isolatedVaultSession()
        vault.cache = cache
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked)
        let bridgeRequest = ChromeFillRequest(version: 1, id: UUID().uuidString,
            url: "https://example.com/login", mode: "passkey-get", recentItemID: nil, choose: false,
            allowUnlock: true, passkeyOptions: "{\"publicKey\":{\"rpId\":\"example.com\",\"challenge\":\"\(challenge)\",\"userVerification\":\"required\"}}")
        // The old passive list mode is gone: the native host refuses it before any lookup.
        do {
            let input = Pipe(), output = Pipe()
            let controller = ChromeFillController(connection: .chromeFixture,
                input: input.fileHandleForReading, output: output.fileHandleForWriting,
                vault: vault, unlockVault: { _, _ in XCTFail("Refused request asked to unlock") },
                presentWindow: { _ in XCTFail("Refused request presented UI") }) {}
            let passive = ChromeFillRequest(version: 1, id: UUID().uuidString, url: bridgeRequest.url, mode: "passkey-list",
                recentItemID: nil, choose: false, allowUnlock: false, passkeyOptions: bridgeRequest.passkeyOptions)
            controller.start()
            try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(JSONEncoder().encode(passive)))
            let first = try await Task.detached { try ChromeFraming.read(from: output.fileHandleForReading) }.value
            let refused = try JSONDecoder().decode(ChromeFillResponse.self, from: first)
            XCTAssertEqual(refused.status, "cancelled"); XCTAssertNil(refused.suggestions)
            controller.finish()
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }

        // The native panel requires a selection or its own verification. Exercise
        // the complete frame protocol and the real SDK's signed UP/UV flags.
        for scenario in ["legacy-unlocked", "native-locked", "native-unlocked", "native-preferred", "native-discouraged",
                         "native-choice", "native-stale", "native-error"] {
            let native = scenario.hasPrefix("native-")
            let startsLocked = scenario == "native-locked"
            let manual = scenario == "native-choice" || scenario == "native-error"
            if startsLocked { vault.lock(); vault.biometricEnabled = true }
            else if !vault.isUnlocked { await vault.unlock(password: TEST_PASSWORD) }
            var ceremony = bridgeRequest
            if scenario == "native-preferred" || scenario == "native-discouraged" {
                ceremony.focusPanel = false
                ceremony.passkeyOptions = bridgeRequest.passkeyOptions?.replacingOccurrences(
                    of: "required", with: String(scenario.dropFirst("native-".count)))
            }
            if native {
                ceremony.panel = ChromePanelState(windowID: 4, tabID: 7, revision: 1,
                    left: 100, top: 50, width: 1000, height: 800, contentInset: 88, visible: true)
            }
            var unlockPrompts = 0
            var verifications = 0
            var windowPresentations = 0
            let input = Pipe(), output = Pipe()
            let completed = expectation(description: "Explicit passkey ceremony completes: \(scenario)")
            var ceremonyFinished = false
            let controller = ChromeFillController(connection: .chromeFixture,
                input: input.fileHandleForReading,
                output: output.fileHandleForWriting, vault: vault,
                presentWindow: { _ in windowPresentations += 1 }) {
                ceremonyFinished = true
                completed.fulfill()
            }
            if native {
                vault.biometricEnabled = true
                controller.canAuthenticate = { _ in !manual }
                controller.verifyUserRequest = { _, password, _ in
                    verifications += 1
                    return manual ? password == TEST_PASSWORD : password == nil
                }
                controller.authenticateRequest = { session, password, owner in
                    unlockPrompts += 1
                    XCTAssertNil(password)
                    return await session.unlock(password: TEST_PASSWORD, request: owner)
                }
                controller.passkeyPanel.browserIsFrontmost = { _ in true }
                controller.passkeyPanel.present = { window, takingKey in
                    windowPresentations += 1
                    MacPopupWindow.present(window, takingKey: takingKey)
                }
            }
            // Model background.js's live panel protocol, including its 500 ms
            // lease refresh. A one-shot state expires after two seconds even when
            // the injected browser stays frontmost. Confirmation shares revisions.
            func sendPanelState(mode: String, confirmation: String? = nil) throws {
                var state = try XCTUnwrap(ceremony.panel)
                state.revision += 1
                ceremony.panel = state
                let update = ChromeFillRequest(version: 1, id: ceremony.id, url: ceremony.url,
                    mode: mode, recentItemID: nil, choose: true, panel: state, confirmation: confirmation)
                try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(JSONEncoder().encode(update)))
            }
            let updates = Task {
                guard native else { return }
                do {
                    while !ceremonyFinished {
                        try await Task.sleep(for: .milliseconds(500))
                        guard !Task.isCancelled, !ceremonyFinished else { return }
                        try sendPanelState(mode: "panel-state")
                    }
                } catch is CancellationError {
                } catch { XCTFail("Panel state update failed in \(scenario): \(error)") }
            }
            defer { updates.cancel() }
            let replies = Task { () throws -> Data in
                while true {
                    let data = try await Task.detached { try ChromeFraming.read(from: output.fileHandleForReading) }.value
                    let reply = try JSONDecoder().decode(ChromeFillResponse.self, from: data)
                    if reply.status != "confirm" { return data }
                    try sendPanelState(mode: "panel-confirm",
                        confirmation: scenario == "native-stale" ? UUID().uuidString : reply.confirmation)
                }
            }
            try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(JSONEncoder().encode(ceremony)))
            controller.start()
            // legacy-unlocked: a passkey-get without the native panel is refused as invalid.
            if manual {
                // Without a sensor even one match needs a native choice.
                for _ in 0..<300 where controller.browserPasskeys.isEmpty || !controller.passkeyPanel.visible {
                    try await Task.sleep(for: .milliseconds(10))
                }
                try await Task.sleep(for: .milliseconds(200))
                XCTAssertFalse(controller.usingPasskey, "\(scenario): no sign-in without a click")
                XCTAssertFalse(ceremonyFinished, scenario)
                let identity = try XCTUnwrap(controller.browserPasskeys.first, scenario)
                if scenario == "native-error" {
                    // Make the SDK assertion fail after the click.
                    controller.browserRequest = try BrowserPasskeyRequest(url: ceremony.url,
                        json: "{\"publicKey\":{\"rpId\":\"example.com\",\"challenge\":\"\(challenge)\",\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"AQID\"}]}}", creating: false)
                }
                controller.choosePasskey(identity)
                if scenario == "native-choice" {
                    for _ in 0..<300 where controller.activeApproval == nil { try await Task.sleep(for: .milliseconds(10)) }
                    let approval = try XCTUnwrap(controller.activeApproval)
                    XCTAssertEqual(approval.mode, .password)
                    approval.password = TEST_PASSWORD
                    approval.submitPassword()
                }
            }
            if scenario == "native-error" {
                for _ in 0..<500 where controller.message == nil { try await Task.sleep(for: .milliseconds(10)) }
                XCTAssertNotNil(controller.message)
                XCTAssertFalse(controller.usingPasskey)
                XCTAssertEqual(controller.browserPasskeys.count, 1)
                XCTAssertNotNil(controller.selectedPasskey, "The failed identity stays visible")
                XCTAssertNotNil(controller.passkeyPanel.window)
                controller.useBrowser()
            }
            await fulfillment(of: [completed], timeout: 10)
            controller.finish() // Also closes the pipes if automatic completion regresses.
            let framed = try await replies.value
            let reply = try JSONDecoder().decode(ChromeFillResponse.self, from: framed)
            // A refused request has no id to echo.
            XCTAssertEqual(reply.id, scenario == "legacy-unlocked" ? "" : ceremony.id)
            XCTAssertEqual(unlockPrompts, startsLocked ? 1 : 0, "\(scenario): only a locked Vault asks, once")
            XCTAssertEqual(verifications, native && !startsLocked && scenario != "native-error" ? 1 : 0, scenario)
            if scenario == "legacy-unlocked" || scenario == "native-stale" {
                XCTAssertEqual(reply.status, "cancelled")
                XCTAssertNil(reply.passkey, "\(scenario) cannot sign")
                try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
                continue
            }
            if scenario == "native-error" {
                XCTAssertEqual(reply.status, "fallback")
                XCTAssertNil(reply.passkey)
                try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
                continue
            }
            XCTAssertEqual(reply.status, "ok", "\(scenario): \(controller.message ?? "no panel error")")
            let automatic = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(XCTUnwrap(reply.passkey).utf8)) as? [String: Any])
            XCTAssertEqual(automatic["id"] as? String, response["id"] as? String)
            let automaticBody = try XCTUnwrap(automatic["response"] as? [String: Any])
            let automaticSignature = try P256.Signing.ECDSASignature(derRepresentation: bytes(automaticBody, "signature"))
            let automaticData = try bytes(automaticBody, "authenticatorData") + Data(SHA256.hash(data: bytes(automaticBody, "clientDataJSON")))
            XCTAssertEqual(automaticData[32] & 5, 5)
            XCTAssertTrue(publicKey.isValidSignature(automaticSignature,
                for: automaticData))
            XCTAssertTrue(vault.isUnlocked, "Using the bridge keeps the authenticated session unlocked")
            XCTAssertEqual(windowPresentations, 1, scenario)
            try? input.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
        }

        // A request without the native panel cannot sign; it keeps the identities and fallback alive.
        let failedInput = Pipe(), failedOutput = Pipe()
        var failedRequestFinished = false
        var failurePresentations = 0
        let failedController = ChromeFillController(connection: .chromeFixture,
            input: failedInput.fileHandleForReading,
            output: failedOutput.fileHandleForWriting, vault: vault,
            presentWindow: { _ in failurePresentations += 1 }) { failedRequestFinished = true }
        failedController.request = bridgeRequest
        failedController.browserRequest = try BrowserPasskeyRequest(url: "https://example.com/login",
            json: "{\"publicKey\":{\"rpId\":\"example.com\",\"challenge\":\"\(challenge)\",\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"AQID\"}]}}", creating: false)
        failedController.browserPasskeys = [selected]
        failedController.usePasskey(selected)
        for _ in 0..<100 where failedController.message == nil {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertNotNil(failedController.message)
        XCTAssertEqual(failurePresentations, 1, "A signing error must still offer recovery")
        XCTAssertFalse(failedController.usingPasskey)
        XCTAssertFalse(failedRequestFinished, "Failure must leave the provider choices open")
        XCTAssertEqual(failedController.browserPasskeys.count, 1)
        failedController.useBrowser()
        XCTAssertTrue(failedRequestFinished)
        let fallback = try JSONDecoder().decode(ChromeFillResponse.self,
            from: ChromeFraming.read(from: failedOutput.fileHandleForReading))
        XCTAssertEqual(fallback.status, "fallback")
        try? failedInput.fileHandleForWriting.close(); try? failedOutput.fileHandleForReading.close()
        vault.lock()
        do {
            _ = try await assertion.assert(client: client, selected: selected, freshlyVerified: true, authorized: { false })
            XCTFail("Locked vault must not sign")
        } catch { }
    }

    @MainActor func testOfficialMacSDKEncryptDecryptAndUnlock() async throws {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(
                password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf,
                    masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        let draft = LoginDraft(name: "Public Mac fixture", username: "public-user", password: "public-password",
            notes: "Public note", websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP")
        let payload = try await LoginDraft.payload(raw: nil, draft: draft, client: client)
        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains(draft.password))
        let encrypted = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        let decrypted = try await client.vault().ciphers().decrypt(cipher: encrypted.sdkValue())
        XCTAssertEqual(decrypted.name, draft.name)
        XCTAssertEqual(decrypted.login?.password, draft.password)
        let code = try client.vault().generateTotp(key: draft.totp, time: Date(timeIntervalSince1970: 1234567890))
        XCTAssertEqual(code.code.count, 6)
        let session = isolatedVaultSession()
        let object = try JSONSerialization.jsonObject(with: payload)
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object]])
        session.cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: Date())
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.items.first?.name, draft.name)
        session.lock()
        XCTAssertTrue(session.items.isEmpty)
        XCTAssertFalse(session.isUnlocked)
    }
}
