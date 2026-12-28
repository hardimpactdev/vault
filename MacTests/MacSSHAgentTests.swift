import XCTest
import BitwardenSdk
@testable import Vault
@testable import VaultCore

@MainActor final class MacSSHAgentTests: XCTestCase {
    func testSDKSSHItemsRemainEncryptedOnDiskAndOutOfAutofill() async throws {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        let user = "00000000-0000-0000-0000-000000000001"
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(userId: user, kdfParams: kdf,
            email: TEST_EMAIL, accountCryptographicState: .v1(privateKey: PRIVATE_KEY),
            method: .masterPasswordUnlock(password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        let key = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let id = "00000000-0000-0000-0000-000000000050"
        let view = CipherView(id: id, organizationId: nil, folderId: nil, collectionIds: [], key: nil,
            name: "Public SSH fixture", notes: nil, type: .sshKey, login: nil, identity: nil, card: nil,
            secureNote: nil, sshKey: key, bankAccount: nil, driversLicense: nil, passport: nil,
            favorite: false, reprompt: .none, organizationUseTotp: false, edit: true, permissions: nil,
            viewPassword: true, localData: nil, attachments: nil, attachmentDecryptionFailures: nil,
            fields: nil, passwordHistory: nil, creationDate: .now, deletedDate: nil, revisionDate: .now,
            archivedDate: nil, partial: false)
        let cipher = try await client.vault().ciphers().encrypt(cipherView: view).cipher
        let encrypted = try XCTUnwrap(cipher.sshKey)
        var row: [String: Any] = ["id": id, "type": 5, "name": cipher.name as Any,
            "revisionDate": "2026-10-11T00:00:00Z", "key": cipher.key as Any,
            "sshKey": ["privateKey": encrypted.privateKey, "publicKey": encrypted.publicKey as Any,
                       "keyFingerprint": encrypted.fingerprint as Any]]
        var additionalRows: [[String: Any]] = []
        func cache() throws -> EncryptedVault {
            EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
                kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
                encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
                sync: try JSONSerialization.data(withJSONObject: ["profile": ["id": user], "ciphers": [row] + additionalRows]), syncedAt: .now)
        }
        let cached = try cache()
        XCTAssertFalse(String(decoding: cached.sync, as: UTF8.self).contains(key.privateKey))
        let session = isolatedVaultSession()
        session.cache = cached
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.sshKeys.first?.id, id)
        let material = try await session.loadSSHKeyMaterial()
        XCTAssertEqual(material.first?.privateKey, key.privateKey)
        XCTAssertEqual(session.items.first?.sshPublicKey, key.publicKey)
        XCTAssertEqual(session.items.first?.typeLabel, "SSH key")
        let signing = NativeSSHAgent.Request(id: 1, kind: "sign", cipher_id: id, process: "ssh", forwarding: false)
        XCTAssertTrue(MacSSHAgent.permitsSigning(signing, vault: session), "Unlocked keys sign without a separate approval")
        XCTAssertFalse(MacSSHAgent.permitsSigning(.init(id: 2, kind: "sign", cipher_id: "missing", process: "ssh", forwarding: false), vault: session))
        XCTAssertTrue(MacSSHAgent.permitsSigning(.init(id: 3, kind: "sign", cipher_id: id, process: "ssh", forwarding: true), vault: session))
        XCTAssertFalse(MacSSHAgent.permitsSigning(.init(id: 4, kind: "unlock", cipher_id: id, process: "ssh", forwarding: false), vault: session))

        // An unverified client has no identity to reuse, so each of its signatures needs its own approval.
        // Verified clients and the minute of grace are covered below and in SSHGraceTests.
        let agent = MacSSHAgent()
        agent.session = session
        agent.history = AccessHistory(defaults: nil)
        let panel = AccessRequestPanel()
        var presented = 0
        panel.present = { _ in presented += 1; panel.approval?.attached() }
        agent.panel = panel
        var asking = AccessRequester(name: "Terminal", bundleIdentifier: "com.apple.Terminal", chain: ["git", "ssh"])
        agent.requester = { _ in asking }
        var reasons: [String] = []
        var approve = true
        agent.canAuthenticate = { _ in true }
        agent.confirm = { _, reason in
            reasons.append(reason)
            if !approve { panel.cancel(); return false }
            return true
        }
        session.biometricEnabled = true
        let sign = await agent.handle(signing)
        XCTAssertTrue(sign)
        XCTAssertEqual(presented, 1, "A new app sees the request window")
        XCTAssertEqual(reasons, ["approve one SSH signature for Terminal"])
        XCTAssertNil(panel.request, "The window closes after the answer")

        let again = await agent.handle(signing)
        XCTAssertTrue(again)
        XCTAssertEqual(presented, 2, "The same app and key still prompt")
        // Switching keys must prompt too.
        let secondID = "00000000-0000-0000-0000-000000000051"
        var second = row; second["id"] = secondID; additionalRows = [second]
        session.cache = try cache()
        await session.unlock(password: TEST_PASSWORD)
        let anotherKey = await agent.handle(.init(id: 6, kind: "sign", cipher_id: secondID, process: "ssh", forwarding: false))
        XCTAssertTrue(anotherKey); XCTAssertEqual(presented, 3, "The new key needs its own approval")
        additionalRows = []
        asking = AccessRequester(name: "Script", path: "/usr/local/bin/script")
        approve = false
        let other = await agent.handle(signing)
        XCTAssertFalse(other, "Another app asks again and can be denied")
        XCTAssertEqual(presented, 4)
        XCTAssertEqual(agent.history.entries.map(\.outcome), [.cancelled, .allowed, .allowed, .allowed])
        XCTAssertEqual(agent.history.entries.map(\.operation), [.sshSign, .sshSign, .sshSign, .sshSign])
        let forwarded = await agent.handle(.init(id: 5, kind: "sign", cipher_id: id, process: "ssh", forwarding: true))
        XCTAssertFalse(forwarded, "A forwarded request can be denied")
        // Without a verified signer, every forwarded signature still prompts.
        asking = AccessRequester(name: "Terminal", bundleIdentifier: "com.apple.Terminal", chain: ["ssh"], destination: "first-hop.public.invalid")
        let forwardedRequest = NativeSSHAgent.Request(id: 50, kind: "sign", cipher_id: id, process: "ssh", forwarding: true)
        approve = true
        let countBefore = presented
        var forwardedDetails: [AccessRequester] = []
        panel.present = { _ in
            presented += 1
            if let requester = panel.request?.requester { forwardedDetails.append(requester) }
            panel.approval?.attached()
        }
        for _ in 0..<2 {
            let allowed = await agent.handle(forwardedRequest)
            XCTAssertTrue(allowed)
        }
        XCTAssertEqual(presented, countBefore + 2)
        XCTAssertTrue(forwardedDetails.allSatisfy { $0.forwarding })
        XCTAssertTrue(forwardedDetails.allSatisfy { $0.detail?.contains("First hop: first-hop.public.invalid") == true })
        XCTAssertTrue(forwardedDetails.allSatisfy { $0.detail?.contains("Remote command and destination are unavailable") == true })
        XCTAssertEqual(reasons.suffix(2), ["approve this forwarded SSH signature", "approve this forwarded SSH signature"])
        XCTAssertFalse(MacSSHAgent.permitsSigning(.init(id: 51, kind: "sign", cipher_id: nil, process: "ssh", forwarding: true), vault: session))
        let missing = await agent.handle(.init(id: 52, kind: "sign", cipher_id: "missing", process: "ssh", forwarding: true))
        XCTAssertFalse(missing); XCTAssertEqual(presented, countBefore + 2)
        // Forwarded unlock must not seed a local or remote app grant.
        let forwardOnly = MacSSHAgent(); forwardOnly.session = session; forwardOnly.history = AccessHistory(defaults: nil)
        forwardOnly.requester = { _ in asking }; forwardOnly.panel = AccessRequestPanel()
        session.lock(); session.biometricEnabled = false
        forwardOnly.panel.present = { _ in
            forwardOnly.panel.approval?.password = TEST_PASSWORD
            forwardOnly.panel.approval?.submitPassword()
        }
        let unlocked = await forwardOnly.handle(.init(id: 53, kind: "unlock", cipher_id: nil, process: "ssh", forwarding: true))
        XCTAssertTrue(unlocked)
        session.biometricEnabled = true
        asking = AccessRequester(name: "Forward-only app", bundleIdentifier: "public.forward-only")
        forwardOnly.canAuthenticate = { _ in true }; forwardOnly.confirm = { _, _ in true }
        var forwardOnlyPrompts = 0
        forwardOnly.panel.present = { _ in forwardOnlyPrompts += 1; forwardOnly.panel.approval?.attached() }
        for _ in 0..<2 {
            let allowed = await forwardOnly.handle(forwardedRequest)
            XCTAssertTrue(allowed)
        }
        let firstLocalUse = await forwardOnly.handle(signing)
        XCTAssertTrue(firstLocalUse); XCTAssertEqual(forwardOnlyPrompts, 3)
        XCTAssertNil(forwardOnly.grace, "Neither the unlock nor an unverified client starts grace")

        // A verified client: one prompt, then a local signature at once and a forwarded one after a wait.
        let hybrid = MacSSHAgent(); hybrid.session = session; hybrid.history = AccessHistory(defaults: nil)
        let hybridPanel = AccessRequestPanel()
        hybrid.panel = hybridPanel
        var hybridPrompts: [AccessRequestPanel.Request?] = []
        hybridPanel.present = { _ in hybridPrompts.append(hybridPanel.request); hybridPanel.approval?.attached() }
        hybrid.canAuthenticate = { _ in true }; hybrid.confirm = { _, _ in true }
        let verified = AccessRequester(name: "Terminal", path: "/Terminal.app",
                                       signer: .init(teamID: "", signingIdentifier: "com.apple.ssh"))
        hybrid.requester = { _ in verified }
        let stage1 = await hybrid.handle(signing), local = await hybrid.handle(signing)
        XCTAssertTrue(stage1); XCTAssertTrue(local)
        XCTAssertEqual(hybridPrompts.count, 1, "The follow-up reuses the minute")
        XCTAssertEqual(hybridPrompts.first??.showsGraceNote, true)
        XCTAssertEqual(hybridPrompts.first??.title, "Terminal wants to sign with ‘Public SSH fixture’")
        let held = Task { await hybrid.handle(forwardedRequest) }
        let heldUntil = ContinuousClock.now + .seconds(3)
        while hybrid.waiting.isEmpty && ContinuousClock.now < heldUntil { await Task.yield() }
        XCTAssertEqual(hybrid.waiting.count, 1, "A forwarded follow-up waits for a Cancel")
        session.lock(); hybrid.vaultLocked()
        let heldAnswer = await held.value
        XCTAssertFalse(heldAnswer); XCTAssertNil(hybrid.grace)
        XCTAssertTrue(hybrid.recent.isEmpty); XCTAssertEqual(hybridPrompts.count, 1)
        hybrid.stop()
        await session.unlock(password: TEST_PASSWORD)

        // A guessed app always prompts.
        asking = AccessRequester(name: "Forward-only app", bundleIdentifier: "public.forward-only", guessed: true)
        let guessedApproved = await forwardOnly.handle(signing)
        XCTAssertTrue(guessedApproved); XCTAssertEqual(forwardOnlyPrompts, 4, "A guessed front app prompts again")
        asking = AccessRequester(name: "Guessed app", bundleIdentifier: "public.guessed", guessed: true)
        for expected in [5, 6] {
            let allowed = await forwardOnly.handle(signing)
            XCTAssertTrue(allowed); XCTAssertEqual(forwardOnlyPrompts, expected, "Every guessed request prompts")
        }

        // Unlocking to list keys must never approve a subsequent local signature.
        session.lock(); session.biometricEnabled = false
        forwardOnly.panel.present = { _ in
            forwardOnly.panel.approval?.password = TEST_PASSWORD
            forwardOnly.panel.approval?.submitPassword()
        }
        let listed = await forwardOnly.handle(.init(id: 54, kind: "unlock", cipher_id: nil, process: "ssh", forwarding: false))
        XCTAssertTrue(listed)
        session.biometricEnabled = true
        forwardOnly.panel.present = { _ in forwardOnlyPrompts += 1; forwardOnly.panel.approval?.attached() }
        forwardOnly.confirm = { _, _ in forwardOnly.panel.cancel(); return false }
        let denied = await forwardOnly.handle(signing)
        XCTAssertFalse(denied)
        XCTAssertEqual(forwardOnlyPrompts, 7)
        forwardOnly.stop()
        let autoFill = try await VaultReader.read(client: client, response: cached.response(), scope: .autoFill(recordID: nil), vault: cached)
        XCTAssertTrue(autoFill.items.isEmpty); XCTAssertTrue(autoFill.sshKeys.isEmpty)
        session.lock()
        XCTAssertTrue(session.sshKeys.isEmpty)
        asking = AccessRequester(name: "Terminal", bundleIdentifier: "com.apple.Terminal")
        let afterLock = await agent.handle(signing)
        XCTAssertFalse(afterLock, "Lock removes all signing keys")
        XCTAssertFalse(MacSSHAgent.permitsSigning(signing, vault: session), "Lock must revoke signing immediately")
        // A delayed signing result cannot cross lock or the native deadline.
        await session.unlock(password: TEST_PASSWORD)
        let isolated = MacSSHAgent()
        isolated.session = session; isolated.history = AccessHistory(defaults: nil)
        let heldPanel = AccessRequestPanel()
        heldPanel.present = { _ in heldPanel.approval?.attached() }
        isolated.panel = heldPanel; isolated.canAuthenticate = { _ in true }
        isolated.requester = { _ in asking }
        var completion: CheckedContinuation<Bool, Never>?
        isolated.confirm = { _, _ in await withCheckedContinuation { completion = $0 } }
        for changeKey in [false, true] {
            let approval = Task { await isolated.handle(forwardedRequest) }
            let deadline = ContinuousClock.now + .seconds(3)
            while completion == nil && ContinuousClock.now < deadline { await Task.yield() }
            guard let reply = completion else { isolated.stop(); XCTFail("No pending signature"); return }
            completion = nil
            if changeKey { session.items[0].sshFingerprint = "changed" }
            else { session.items[0].favorite.toggle() }
            reply.resume(returning: true)
            let allowed = await approval.value
            XCTAssertEqual(allowed, !changeKey)
            XCTAssertTrue(session.isUnlocked)
        }
        let pending = Task { await isolated.handle(forwardedRequest) }
        let waitingUntil = ContinuousClock.now + .seconds(3)
        while completion == nil && ContinuousClock.now < waitingUntil { await Task.yield() }
        guard completion != nil else { isolated.stop(); _ = await pending.value; XCTFail("Signing evaluation did not start"); return }
        let originalRequester = heldPanel.request?.requester
        asking = AccessRequester(name: "Other app", bundleIdentifier: "public.other-app")
        let concurrent = await isolated.handle(signing)
        XCTAssertFalse(concurrent)
        XCTAssertEqual(heldPanel.request?.requester, originalRequester, "Concurrent requests cannot replace attribution")
        session.lock()
        let interrupted = await pending.value
        XCTAssertFalse(interrupted)
        completion?.resume(returning: true); completion = nil
        await Task.yield()

        await session.unlock(password: TEST_PASSWORD)
        isolated.deadline = .seconds(1)
        let expired = Task { await isolated.handle(forwardedRequest) }
        let expiryWait = ContinuousClock.now + .seconds(3)
        while completion == nil && ContinuousClock.now < expiryWait { await Task.yield() }
        guard completion != nil else { isolated.stop(); _ = await expired.value; XCTFail("Deadline fixture did not start"); return }
        let timedOut = await expired.value
        XCTAssertFalse(timedOut); XCTAssertTrue(session.isUnlocked, "Signing cancellation must not lock an unrelated unlocked session")
        completion?.resume(returning: true)
        await Task.yield()

        isolated.stop(); session.lock()
        row["reprompt"] = 1
        let protected = try cache()
        let result = try await VaultReader.read(client: client, response: protected.response(), scope: .fullVault, vault: protected)
        XCTAssertEqual(result.items.count, 1)
        XCTAssertTrue(result.sshKeys.isEmpty)
    }

    func testSignedSandboxAgentLoadsSDKKeyAndClearsOnLock() async throws {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        let key = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("s-\(UUID().uuidString.prefix(8))").path
        let agent = try NativeSSHAgent(path: path)
        defer { agent.stop() }
        XCTAssertEqual(try agent.replace([VaultSSHKeyMaterial(id: "public-fixture", name: "Public test", privateKey: key.privateKey)]), 0)
        // A second instance must not unlink the active socket.
        XCTAssertThrowsError(try NativeSSHAgent(path: path))
        let publicURL = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-public-\(UUID().uuidString).pub")
        try key.publicKey.write(to: publicURL, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: publicURL) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
        process.arguments = ["-T", publicURL.path]
        process.environment = ProcessInfo.processInfo.environment.merging(["SSH_AUTH_SOCK": path]) { _, new in new }
        process.standardOutput = Pipe(); process.standardError = Pipe()
        try process.run()
        let deadline = Date().addingTimeInterval(10)
        var approved = false
        while process.isRunning && Date() < deadline {
            if let request = agent.poll() {
                XCTAssertEqual(request.kind, "sign")
                XCTAssertEqual(request.cipher_id, "public-fixture")
                let audit = try XCTUnwrap(request.audit_token)
                XCTAssertEqual(audit.count, MemoryLayout<audit_token_t>.size)
                XCTAssertEqual(audit.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }.val.5,
                               UInt32(process.processIdentifier))
                let requester = AccessRequester.sshPeer(pid: UInt32(process.processIdentifier), token: audit)
                XCTAssertEqual(requester.signer?.signingIdentifier, "com.apple.ssh-add")
                XCTAssertEqual(requester.signer?.isAppleSSH, true)
                XCTAssertNotEqual(requester.name, "An unverified SSH client")
                XCTAssertTrue(agent.pending(request.id))
                XCTAssertTrue(agent.respond(request.id, allow: true))
                XCTAssertFalse(agent.pending(request.id))
                approved = true
            }
            try await Task.sleep(for: .milliseconds(20))
        }
        if process.isRunning { process.terminate(); XCTFail("SSH signing timed out"); return }
        XCTAssertTrue(approved)
        XCTAssertEqual(process.terminationStatus, 0)
        agent.lock()
        XCTAssertNil(agent.poll())
        XCTAssertEqual(try agent.replace([]), 0)
        agent.stop()
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
    }
}
