import XCTest
import CryptoKit
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault

@MainActor final class OfflineEditingTests: XCTestCase {
    private let itemID = "00000000-0000-0000-0000-000000000071"
    private let revision = "2026-10-12T00:00:00Z"
    private var directory: URL!
    private var disk: EncryptedVault!
    private var server: [[String: Any]] = []
    private var vault: VaultSession!
    private var sdk: Client!
    private var serverAccountID = "00000000-0000-0000-0000-000000000001"
    private var serverFolders: [[String: Any]] = []
    private var failWriteNumber: Int?
    private var afterWrite: (() -> Void)?
    private var writes = 0
    private var online = false
    private var lostReply = false
    private var failCache = false
    private var failBeforeCommit = false
    private var failAfterWrite = false
    private var lockDuringWrite = false
    private var lockDuringRead = false
    private var recovery: VaultWriteRecovery { .init(directory: directory) }
    private var pendingURL: URL { directory.appendingPathComponent("pending-changes-v1.json") }
    private var store: VaultPendingStore { .init(directory: directory) }
    private var draft: LoginDraft { LoginDraft(name: "Public offline login", username: "public@example.com", password: "public-new-password", notes: "public-private-note", websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP") }
    private func data(_ object: Any) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
    private func cache(_ ciphers: [[String: Any]], key: String = MASTER_KEY_WRAPPED_USER_KEY) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: key, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": serverAccountID], "ciphers": ciphers, "folders": serverFolders]), syncedAt: .now)
    }
    private func session(readScope: VaultReadScope = .fullVault,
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
    private func enqueue(existing: Bool = true) async throws {
        let result = await vault.saveLogin(draft, itemID: existing ? itemID : nil, revision: existing ? revision : nil)
        XCTAssertTrue(result, vault.error ?? "")
        XCTAssertEqual(writes, 0); XCTAssertEqual(vault.pendingItems.count, 1)
    }

    func testOnlyQueuedChangesBypassUnchangedServerRevision() async throws {
        try await enqueue()
        XCTAssertTrue(vault.hasPublishablePendingChanges)
        server[0]["revisionDate"] = "2026-10-13T00:00:00Z"
        online = true
        await vault.sync(automatic: true)
        XCTAssertTrue(vault.hasPendingChanges)
        XCTAssertFalse(vault.hasPublishablePendingChanges)
        let result = await vault.sync(automatic: true)
        XCTAssertEqual(result, .unchanged)
        XCTAssertEqual(writes, 0)
    }

    func testReviewCannotCrossUnlocks() async throws {
        let item = try XCTUnwrap(vault.items.first)
        let reviewed = OTPSetupConfirmation(item, in: vault.sessionGeneration)
        try await enqueue()
        let previous = try XCTUnwrap(vault.pendingItems.first).snapshot
        vault.lock()
        await vault.unlock(password: TEST_PASSWORD)
        await vault.discardPendingChange(previous)
        XCTAssertTrue(vault.hasPendingChanges)
        XCTAssertFalse(reviewed.reviewed.matches(item, in: vault.unlockedSessionID))
    }

    func testAutomaticSyncDefersOpenLoginEditorAndPublishesOtherDraft() async throws {
        try await enqueue()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        var other = draft
        other.name = "Other public draft"
        let queued = await vault.saveLogin(other, itemID: nil, revision: nil)
        XCTAssertTrue(queued)
        let editor = AnyView(LoginEditor(vault: vault, pending: pending).environment(\.scenePhase, .active))
        #if os(macOS)
        let host = NSHostingController(rootView: editor)
        let window = NSWindow(contentViewController: host)
        window.makeKeyAndOrderFront(nil)
        defer { window.orderOut(nil) }
        #else
        let host = UIHostingController(rootView: editor)
        let window = UIWindow(windowScene: try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene))
        window.rootViewController = host
        window.makeKeyAndVisible()
        defer { window.isHidden = true }
        #endif
        try await Task.sleep(for: .milliseconds(200))
        online = true
        await vault.sync(automatic: true)
        XCTAssertNil(vault.syncIssue)
        XCTAssertEqual(writes, 1)
        XCTAssertTrue(vault.items.contains { $0.name == other.name })
        XCTAssertEqual(try store.load()?.changes.map { $0.snapshot(in: vault.sessionGeneration) }, [pending.snapshot])
        XCTAssertEqual(vault.editorAccess(itemID: itemID, pending: pending, requires: \.canEdit), .allowed)
        host.rootView = AnyView(EmptyView())
        try await Task.sleep(for: .milliseconds(200))
        await vault.sync(automatic: true)
        XCTAssertEqual(writes, 2)
        XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first { $0.id == itemID }?.password, draft.password)
    }

    func testReopenedPendingEditorPublishesOnlySavedVersion() async throws {
        try await enqueue(existing: false)
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let old = UUID(), current = UUID()
        vault.beginPendingEdit(pending, token: old)
        vault.beginPendingEdit(pending, token: current)
        vault.endPendingEdit(old)
        online = true
        await vault.sync(automatic: true)
        XCTAssertEqual(writes, 0)
        var edited = draft
        edited.password = "public-revised-password"
        let saved = await vault.savePendingLogin(edited, pending: pending)
        XCTAssertTrue(saved, vault.error ?? "")
        vault.endPendingEdit(current)
        await vault.sync()
        XCTAssertEqual(writes, 1)
        XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertTrue(vault.items.contains { $0.password == edited.password })
    }

    func testDeferredPendingEditDetectsServerConflictAfterClose() async throws {
        try await enqueue()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let token = UUID()
        vault.beginPendingEdit(pending, token: token)
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true
        await vault.sync(automatic: true)
        XCTAssertEqual(vault.editorAccess(itemID: itemID, pending: pending, requires: \.canEdit), .allowed)
        XCTAssertEqual(vault.pendingItems.first?.snapshot, pending.snapshot)
        vault.endPendingEdit(token)
        await vault.sync()
        XCTAssertEqual(writes, 0)
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        XCTAssertEqual(review.pending.item.password, draft.password)
        XCTAssertEqual(review.server.password, "public-old-password")
    }

    func testPendingEditorOpeningDuringPublicationReadDefersWriteUntilLock() async throws {
        try await enqueue()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let previous = try XCTUnwrap(OfflineProtocol.handler)
        OfflineProtocol.handler = { [self] request in
            if request.url?.lastPathComponent == itemID {
                vault.beginPendingEdit(pending, token: UUID())
            }
            return try previous(request)
        }
        online = true
        await vault.sync()
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(vault.pendingItems.first?.snapshot, pending.snapshot)
        OfflineProtocol.handler = previous
        vault.lock()
        await vault.unlock(password: TEST_PASSWORD)
        await vault.sync()
        XCTAssertEqual(writes, 1)
        XCTAssertFalse(vault.hasPendingChanges)
    }

    func testPendingEditorRequiresCurrentQueueIdentityVersionStateAndAccess() async throws {
        try await enqueue()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let saved = try XCTUnwrap(store.load())
        vault.beginPendingEdit(pending, token: UUID())
        func access() -> VaultSession.EditorAccess {
            vault.editorAccess(itemID: itemID, pending: pending, requires: \.canEdit)
        }
        XCTAssertEqual(access(), .allowed)
        var queue = saved
        queue.changes[0].editVersion = UUID()
        try seed(queue)
        XCTAssertEqual(access(), .denied)
        queue = saved
        queue.changes[0].state = .conflict
        try seed(queue)
        XCTAssertEqual(access(), .denied)
        queue.changes = []
        try seed(queue)
        XCTAssertEqual(access(), .denied)
        try seed(saved)
        XCTAssertEqual(access(), .allowed)
        vault.items[0].canViewSecrets = false
        XCTAssertEqual(access(), .denied)
        vault.items[0].canViewSecrets = true
        try recovery.mark()
        XCTAssertEqual(access(), .denied)
        XCTAssertFalse(vault.isUnlocked)
    }

    func testUnrelatedPublicationCoversEditorsAndRestoresAccessAcrossRevisionConflict() async throws {
        try await enqueue(existing: false)
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true
        var sawWrite = false
        afterWrite = { [self] in
            sawWrite = true
            XCTAssertTrue(recovery.required)
            XCTAssertFalse(vault.canReleaseCredentials())
            XCTAssertFalse(vault.canReveal(vault.items[0]))
            XCTAssertEqual(vault.editorAccess(itemID: itemID, requires: \.canEdit), .covered)
            XCTAssertEqual(vault.editorAccess(itemID: itemID, requires: \.canDuplicate), .covered)
            XCTAssertTrue(vault.isUnlocked)
        }
        await vault.sync()
        XCTAssertTrue(sawWrite)
        XCTAssertTrue(vault.hasEditConflict(itemID: itemID, revision: revision))
        XCTAssertEqual(vault.editorAccess(itemID: itemID, requires: \.canEdit), .allowed)
        XCTAssertEqual(vault.editorAccess(itemID: itemID, requires: \.canDuplicate), .allowed)
        vault.items[0].serverAllowsEdit = false
        XCTAssertEqual(vault.editorAccess(itemID: itemID, requires: \.canDuplicate), .denied)
    }

    func testOwnedUploadKeepsProgressAndCancelWithoutReleasingCredentials() async throws {
        let file = directory.appendingPathComponent("fixture.txt")
        try Data("Public fixture".utf8).write(to: file)
        let item = try XCTUnwrap(vault.items.first)
        online = true
        let previous = try XCTUnwrap(OfflineProtocol.handler)
        var cancelled = false
        OfflineProtocol.handler = { [self] request in
            guard request.url?.path.contains("/attachment") == true else { return try previous(request) }
            XCTAssertTrue(recovery.required)
            XCTAssertFalse(vault.canReleaseCredentials())
            XCTAssertFalse(vault.canReveal(item))
            XCTAssertEqual(vault.detailAccess(item), .transfer)
            XCTAssertEqual(vault.attachmentProgress, 0)
            XCTAssertEqual(vault.attachmentStatus, "Uploading…")
            vault.cancelAttachmentTransfer()
            XCTAssertNil(vault.attachmentItemID)
            XCTAssertEqual(vault.detailAccess(item), .covered)
            cancelled = true
            throw URLError(.cancelled)
        }
        let saved = await vault.uploadAttachment(itemID: item.id, file: file)
        XCTAssertFalse(saved)
        XCTAssertTrue(cancelled)
        XCTAssertFalse(vault.isUnlocked)
    }

    func testDiscardRejectsStaleConfirmation() async throws {
        try await checkStaleConfirmation(copy: false)
    }

    func testSaveAsNewRejectsStaleConfirmation() async throws {
        try await checkStaleConfirmation(copy: true)
    }

    private func checkStaleConfirmation(copy: Bool) async throws {
        let reviewed = try await makeConflict().pending.snapshot
        let original = try XCTUnwrap(store.load())
        for field in ["editVersion", "state", "itemID", "id"] {
            try seed(original)
            await vault.refreshPendingChanges()
            var changed = original.changes[0]
            switch field {
            case "editVersion": changed.editVersion = UUID()
            case "state": changed.state = .queued
            case "itemID": changed = .init(id: changed.id, kind: .create,
                payload: try await LoginDraft.payload(raw: nil, draft: draft, client: sdk), editVersion: changed.editVersion, state: changed.state)
            default: changed = .init(id: UUID(), kind: changed.kind,
                payload: changed.payload, editVersion: changed.editVersion, state: changed.state)
            }
            var newer = original
            newer.changes = [changed]
            try seed(newer)
            if copy {
                let saved = await vault.keepPendingAsNew(reviewed)
                XCTAssertFalse(saved, field)
            } else { await vault.discardPendingChange(reviewed) }
            XCTAssertEqual(try store.load()?.changes.first?.snapshot(in: vault.sessionGeneration), changed.snapshot(in: vault.sessionGeneration), field)
            XCTAssertEqual(try store.load()?.changes.first?.payload, changed.payload, field)
            XCTAssertEqual(vault.pendingItems.first?.snapshot, changed.snapshot(in: vault.sessionGeneration), field)
            XCTAssertTrue(vault.error?.contains("Review the latest pending changes") == true, field)
            XCTAssertEqual(writes, 0)
        }
    }

    func testSaveAsNewKeepsOpaqueMetadataFilteredWebsitesAndLegacyTOTP() async throws {
        let records = try await installMixedWebsites()
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        var edit = draft
        edit.username = "jbswy3dp"
        edit.websiteRows = LoginDraft.WebsiteRow.rows(vault.items.first)
        let bytes = try await LoginDraft.payload(raw: data(server[0]), draft: edit, client: sdk)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        var login = try XCTUnwrap(object["login"] as? [String: Any])
        login["totp"] = login["username"]
        login["fido2Credentials"] = [["credentialId": "public"]]
        object["login"] = login
        object["attachments2"] = ["fixture": "omit"]
        object["favorite"] = true
        let fields: [[String: Any]] = [["type": 1, "name": try XCTUnwrap(object["name"]),
            "value": try XCTUnwrap(object["notes"]), "opaque": ["one": 1]]]
        object["fields"] = fields
        var queue = try VaultPendingChanges(vault: disk)
        let id = UUID()
        queue.changes = [.init(id: id, kind: .update(itemID: itemID, revision: revision), payload: try data(object), state: .conflict)]
        try seed(queue)
        await vault.refreshPendingChanges()
        await vault.keepPendingAsNew(try XCTUnwrap(vault.pendingItems.first).snapshot)
        let change = try XCTUnwrap(store.load()?.changes.first)
        XCTAssertEqual(change.state, .queued, vault.error ?? "")
        XCTAssertNil(change.itemID)
        let copied = try XCTUnwrap(JSONSerialization.jsonObject(with: change.payload) as? [String: Any])
        let content = try XCTUnwrap(copied["login"] as? [String: Any])
        XCTAssertNil(content["fido2Credentials"])
        XCTAssertNil(copied["attachments2"])
        XCTAssertEqual(copied["favorite"] as? Bool, true)
        XCTAssertEqual(copied["opaqueFutureCiphertext"] as? String, object["opaqueFutureCiphertext"] as? String)
        XCTAssertEqual(copied["fields"] as? NSArray, NSArray(array: fields))
        XCTAssertEqual(content["uris"] as? NSArray, NSArray(array: records))
        XCTAssertEqual(vault.pendingItems.first?.item.totp, "jbswy3dp")
        online = true; await vault.sync()
        XCTAssertEqual(writes, 1)
        XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first(where: { $0.id != itemID })?.totp, "jbswy3dp")
    }

    func testUnsupportedSaveAsNewKeepsOriginalQueueEntry() async throws {
        try await enqueue()
        var queue = try XCTUnwrap(store.load())
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: queue.changes[0].payload) as? [String: Any])
        var login = try XCTUnwrap(object["login"] as? [String: Any])
        login["uri"] = object["name"]
        object["login"] = login
        queue.changes[0].payload = try data(object)
        queue.changes[0].state = .conflict
        try seed(queue)
        await vault.refreshPendingChanges()
        await vault.keepPendingAsNew(queue.changes[0].snapshot(in: vault.sessionGeneration))
        XCTAssertNotNil(vault.error)
        XCTAssertEqual(try store.load()?.changes.first?.payload, queue.changes[0].payload)
        XCTAssertEqual(try store.load()?.changes.first?.state, .conflict)
    }

    func testOTPSearchClearsHiddenSelectionAndConfirmsTheExactAccount() async throws {
        let items = ["first", "second"].map {
            VaultItem(id: $0, name: "Example", username: "\($0)@example.org", password: nil,
                      notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
        }
        var selection = OTPLoginSelection()
        selection.id = items[0].id
        selection.filter("Example", in: items)
        let first = try XCTUnwrap(selection.selected(in: items))
        XCTAssertEqual(OTPSetupConfirmation(first, in: vault.sessionGeneration).title, "Save this code to Example (first@example.org)?")
        selection.filter("second", in: items)
        XCTAssertEqual(selection.candidates(in: items).map(\.id), ["second"])
        XCTAssertNil(selection.id)
        XCTAssertNil(selection.selected(in: items))
        selection.filter("", in: items)
        XCTAssertNil(selection.selected(in: items))
        selection.id = items[1].id
        let second = try XCTUnwrap(selection.selected(in: items))
        XCTAssertEqual(OTPSetupConfirmation(second, in: vault.sessionGeneration).title, "Save this code to Example (second@example.org)?")
        #if os(iOS)
        vault.items = items
        let setup = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP")))
        for scheme in [ColorScheme.light, .dark] {
            let view = OTPSetupView(vault: vault, setup: setup)
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "OTP accounts \(scheme)")
        }
        #endif
    }

    func testOTPConfirmationSurvivesAutomaticSyncButRejectsChangedAccount() async throws {
        let reviewed = OTPSetupConfirmation(try XCTUnwrap(vault.items.first), in: vault.sessionGeneration)
        var changed = draft
        changed.name = "Renamed account"
        changed.username = "other@example.org"
        let payload = try await LoginDraft.payload(raw: data(server[0]), draft: changed, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true
        await vault.sync(automatic: true, force: true)
        let current = try XCTUnwrap(vault.items.first)
        XCTAssertEqual(current.name, changed.name)
        XCTAssertEqual(current.username, changed.username)
        XCTAssertNotEqual(current.cipherRevision, reviewed.revisionDate)
        XCTAssertEqual(current.totp, reviewed.previousSeed)
        XCTAssertEqual(reviewed.title, "Save this code to Public offline login (public@example.com)?")
        online = false // A stale local confirmation must fail even before the GET.
        let setup = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXQ")))
        let saved = await vault.saveCode(setup, confirmation: reviewed)
        XCTAssertFalse(saved)
        XCTAssertTrue(vault.error?.contains("login changed") == true, vault.error ?? "")
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertFalse(recovery.required)
        XCTAssertEqual(writes, 0)
    }

    func testOTPConfirmationRejectsServerRevisionChangeAlone() async throws {
        let reviewed = OTPSetupConfirmation(try XCTUnwrap(vault.items.first), in: vault.sessionGeneration)
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true
        let setup = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXQ")))
        let saved = await vault.saveCode(setup, confirmation: reviewed)
        XCTAssertFalse(saved)
        XCTAssertTrue(vault.error?.contains("login changed") == true, vault.error ?? "")
        XCTAssertEqual(writes, 0)
        XCTAssertFalse(recovery.required)
    }

    func testOTPRejectsUsernameChangedOnServerAfterConfirmation() async throws {
        var changed = draft
        changed.username = "other@example.org"
        let payload = try await LoginDraft.payload(raw: data(server[0]), draft: changed, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        online = true
        let setup = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP")))
        let saved = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(try XCTUnwrap(vault.items.first), in: vault.sessionGeneration))
        XCTAssertFalse(saved)
        XCTAssertTrue(vault.error?.contains("login changed") == true, vault.error ?? "")
        XCTAssertEqual(writes, 0)
    }

    func testOTPSetupRejectsEditableSharedLogin() async throws {
        var item = try XCTUnwrap(vault.items.first)
        XCTAssertTrue(OTPUpdate.eligible(item))
        item.organizationID = UUID().uuidString
        item.sharedEditable = true
        XCTAssertTrue(item.canEdit)
        XCTAssertFalse(OTPUpdate.eligible(item))
        vault.items = [item]
        let setup = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Public?secret=JBSWY3DPEHPK3PXP")))
        online = true
        let saved = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(item, in: vault.sessionGeneration))
        XCTAssertFalse(saved)
        XCTAssertEqual(writes, 0)
    }

    func testKeyedOTPUpdateRejectsPartialData() async throws {
        var object = server[0]
        XCTAssertNotNil(object["key"])
        object["partialData"] = ["restricted": true]
        do {
            _ = try await OTPUpdate.payload(raw: data(object), seed: draft.totp, client: sdk)
            XCTFail("Accepted restricted login")
        } catch is VaultError {}
        object["partialData"] = NSNull()
        _ = try await OTPUpdate.payload(raw: data(object), seed: draft.totp, client: sdk)
    }

    func testPasswordCreateRejectsExistingServerIdentifierBeforeCacheReplacement() async throws {
        online = true
        let before = disk
        let previous = try XCTUnwrap(OfflineProtocol.handler)
        OfflineProtocol.handler = { [self] request in
            let (status, raw) = try previous(request)
            guard request.url?.path == "/api/ciphers", request.httpMethod == "POST" else { return (status, raw) }
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            object["id"] = itemID
            return (status, try data(object))
        }
        let request = PasswordSaveRequest(service: "https://new.example.com", username: "other", password: "public")
        let saved = await vault.savePassword(request, choice: .init(accessRevision: vault.accessRevision))
        XCTAssertFalse(saved)
        XCTAssertEqual(writes, 1)
        XCTAssertTrue(recovery.required)
        XCTAssertEqual(disk, before)
        XCTAssertThrowsError(try VaultSession.validateSavedID(UUID().uuidString, updating: itemID, existing: [itemID]))
    }

    func testOnlineLoginVerifiesCanonicalSetupKeysAndClearsRecovery() async throws {
        online = true
        for (entered, expected) in [
            ("jbswy3dpehpk3pxp", "JBSWY3DPEHPK3PXP"),
            ("JBSW Y3DP EHPK 3PXP", "JBSWY3DPEHPK3PXP"),
            ("JBSW-Y3DP-EHPK-3PXP", "JBSWY3DPEHPK3PXP"),
            ("JBSWY3DPEHPK3PXPAA======", "JBSWY3DPEHPK3PXPAA")
        ] {
            var changed = draft
            changed.totp = entered
            let saved = await vault.saveLogin(changed, itemID: itemID, revision: vault.editRevision(itemID: itemID))
            XCTAssertTrue(saved, vault.error ?? "")
            XCTAssertTrue(vault.isUnlocked)
            XCTAssertFalse(recovery.required)
            XCTAssertEqual(vault.items.first?.totp, expected)
        }
        XCTAssertEqual(writes, 4)
    }

    func testOnlineLoginPreservesShortLegacySetupKeyVerbatim() async throws {
        var changed = draft
        changed.username = "jbswy3dp"
        let bytes = try await LoginDraft.payload(raw: data(server[0]), draft: changed, client: sdk)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: bytes)
        var login = try XCTUnwrap(server[0]["login"] as? [String: Any])
        login["totp"] = try XCTUnwrap(cipher.login?.username)
        server[0]["login"] = login
        vault.lock(); disk = try cache(server); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        online = true
        changed = draft
        changed.password = "public-old-password"
        changed.notes = "Only the note changed"
        changed.totp = try XCTUnwrap(vault.items.first?.totp)
        let saved = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertFalse(recovery.required)
        XCTAssertEqual(vault.items.first?.totp, "jbswy3dp")
        XCTAssertEqual(vault.items.first?.notes, changed.notes)
        XCTAssertEqual(writes, 1)
    }

    func testEditingDuplicateURIsRetainsOriginalRowPolicyAndUnknownModes() async throws {
        let modes = [3, 1, 5, 2, 4, 999, -7]
        var login = try XCTUnwrap(server[0]["login"] as? [String: Any])
        let first = try XCTUnwrap((login["uris"] as? [[String: Any]])?.first)
        login["uris"] = modes.map { value in var row = first; row["match"] = value; return row }
        server[0]["login"] = login
        disk = try cache(server)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first)
        XCTAssertEqual(item.rawURIMatches, modes.map(Optional.some))
        XCTAssertEqual(item.uris.last?.match, .never)
        var changed = draft
        var rows = LoginDraft.WebsiteRow.rows(item).reversed().map { row in
            var row = row; row.address = "https://new.example.com/\(row.originalIndex!)"; return row
        }
        rows.remove(at: 2)
        rows.insert(.init(address: "https://example.com"), at: 1)
        changed.websiteRows = rows
        let saved = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        let payload = try XCTUnwrap(store.load()?.changes.first?.payload)
        let decoded = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        XCTAssertEqual(decoded.login?.uris?.map(\.match), [-7, nil, 999, 2, 5, 1, 3])
        let view = try await sdk.vault().ciphers().decrypt(cipher: decoded.sdkValue())
        XCTAssertEqual(view.login?.uris?.map(\.match), [.never, nil, .never, .startsWith, .never, .host, .exact])
        XCTAssertEqual(view.login?.uris?.compactMap(\.uri), changed.addresses)
    }

    func testOfflineDraftIsSDKEncryptedSurvivesRelaunchAndBlocksSignOut() async throws {
        try await enqueue()
        let queue = try XCTUnwrap(store.load())
        let payload = try XCTUnwrap(queue.changes.first?.payload)
        let text = String(decoding: payload, as: UTF8.self)
        for secret in [draft.name, draft.username, draft.password, draft.notes, draft.websites, draft.totp] { XCTAssertFalse(text.contains(secret)) }
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        let decrypted = try await sdk.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        XCTAssertEqual(decrypted.login?.password, draft.password)
        XCTAssertEqual(vault.items.first?.password, "public-old-password") // Authoritative fill cache stays intact.
        vault.lock(); XCTAssertTrue(vault.pendingItems.isEmpty)
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.pendingItems.first?.item.password, draft.password)
        await vault.signOut(); XCTAssertTrue(vault.isUnlocked); XCTAssertNotNil(try store.load())
    }

    #if os(macOS)
    func testMacSignOutWithPendingChangesStaysUnlockedKeepsRecentAndShowsError() async throws {
        try await enqueue()
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let history = AccessHistory(defaults: nil)
        history.record(.chrome, operation: .unlock, outcome: .allowed)
        var cleared = false
        await coordinator.signOut(history: history) { cleared = true }
        XCTAssertFalse(cleared)
        XCTAssertTrue(vault.isUnlocked); XCTAssertEqual(history.entries.count, 1)
        XCTAssertEqual(vault.error, "Sync or discard pending changes before signing out. They are saved only on this device.")
        XCTAssertNotNil(try store.load()); XCTAssertNotNil(vault.cache)

        // Discarding pending changes while another window holds the write lock still refuses without locking.
        let reviewed = try XCTUnwrap(vault.pendingItems.first).snapshot
        await vault.discardPendingChange(reviewed)
        XCTAssertNil(try store.load())
        let held = try recovery.acquire()
        await coordinator.signOut(history: history) { cleared = true }
        held.release()
        XCTAssertFalse(cleared)
        XCTAssertTrue(vault.isUnlocked); XCTAssertEqual(history.entries.count, 1)
        XCTAssertEqual(vault.error, "Vault is saving in another window. Try again when it finishes.")

        // Once clear, sign-out proceeds, locks Vault and wipes Recent.
        await coordinator.signOut(history: history) { cleared = true }
        XCTAssertTrue(cleared)
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(history.entries.isEmpty)
        XCTAssertNil(vault.cache); XCTAssertNil(vault.error)
    }
    #endif

    func testReconnectPublishesOncePreservesOpaqueFieldsAndUpdatesCache() async throws {
        let opaque = server[0]["opaqueFutureCiphertext"] as? String
        try await enqueue(); online = true
        await vault.sync(force: true)
        XCTAssertEqual(writes, 1); XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        XCTAssertFalse(vault.hasPendingChanges, vault.pendingIssue ?? "")
        XCTAssertNil(try store.load()); XCTAssertFalse(recovery.required)
        XCTAssertEqual(vault.items.first?.password, draft.password)
        XCTAssertEqual(server[0]["opaqueFutureCiphertext"] as? String, opaque)
        await vault.sync(); XCTAssertEqual(writes, 1)
    }

    func testNewLoginAndSecureNotePublishAsTwoNewServerEntries() async throws {
        try await enqueue(existing: false)
        var note = RecordDraft(kind: .secureNote); note.name = "Public offline note"; note.notes = "Public note content"
        let result = await vault.saveRecord(note, itemID: nil, revision: nil)
        XCTAssertNotNil(result, vault.error ?? ""); XCTAssertEqual(vault.pendingItems.count, 2)
        online = true; await vault.sync()
        XCTAssertEqual(writes, 2); XCTAssertEqual(vault.items.count, 3); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first(where: { $0.name == note.name })?.notes, note.notes)
    }

    func testConflictingServerRevisionNeverOverwritesAndCanKeepBoth() async throws {
        try await enqueue()
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        XCTAssertEqual(writes, 0); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
        let reviewed = try XCTUnwrap(vault.pendingItems.first).snapshot
        await vault.keepPendingAsNew(reviewed); await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertEqual(vault.items.count, 2)
        XCTAssertEqual(vault.items.first(where: { $0.id == itemID })?.password, "public-old-password")
        XCTAssertFalse(vault.hasPendingChanges)
    }

    func testDeletedOrRestrictedEntryBecomesConflict() async throws {
        for mode in ["missing", "restricted"] {
            if mode == "restricted" { // Restore the public cache for an independent draft.
                disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
            }
            try await enqueue()
            let original = server
            if mode == "missing" { server = [] } else { server[0]["edit"] = false }
            online = true; await vault.sync()
            XCTAssertEqual(writes, 0); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
            await vault.discardPendingChange(try XCTUnwrap(vault.pendingItems.first).snapshot)
            server = original; online = false
        }
    }

    func testLostPostReplyRecoversWithoutDuplicateAndRetainsDraftWhileLocked() async throws {
        try await enqueue(existing: false); online = true; lostReply = true
        await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(recovery.required)
        XCTAssertEqual(try store.load()?.changes.first?.state, .uncertain)
        lostReply = false; await vault.unlock(password: TEST_PASSWORD); await vault.sync()
        XCTAssertTrue(vault.isUnlocked, vault.error ?? ""); XCTAssertFalse(recovery.required)
        XCTAssertEqual(writes, 1); XCTAssertEqual(server.count, 2); XCTAssertFalse(vault.hasPendingChanges)
    }

    func testUnconfirmedWriteIsNotRetriedEvenWhenServerHasNoCopy() async throws {
        try await enqueue(existing: false); online = true; failBeforeCommit = true
        await vault.sync(); XCTAssertEqual(writes, 1); XCTAssertFalse(vault.isUnlocked)
        failBeforeCommit = false; await vault.unlock(password: TEST_PASSWORD); await vault.sync(); await vault.sync()
        // The recovery sync found no match: the change moves to review and is never resent.
        XCTAssertEqual(writes, 1); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
        XCTAssertEqual(try store.load()?.changes.first?.state, .conflict)
        await vault.keepPendingAsNew(try XCTUnwrap(vault.pendingItems.first).snapshot)
        XCTAssertEqual(vault.pendingItems.first?.state, .queued); XCTAssertEqual(writes, 1)
        // Only the explicit keep-as-new choice sends it, once.
        await vault.sync(force: true)
        XCTAssertEqual(writes, 2); XCTAssertFalse(vault.hasPendingChanges, vault.pendingIssue ?? "")
    }

    func testCacheFailureAfterServerSaveRecoversWithoutRepeatingTheWrite() async throws {
        try await enqueue(); online = true; failAfterWrite = true
        await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(recovery.required)
        XCTAssertEqual(try store.load()?.changes.first?.state, .uncertain)
        failAfterWrite = false; failCache = false
        await vault.unlock(password: TEST_PASSWORD); await vault.sync()
        XCTAssertTrue(vault.isUnlocked); XCTAssertFalse(vault.hasPendingChanges); XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.items.first?.password, draft.password)
    }

    func testLockDuringWriteNeverRestoresSecretsOrReplaysTheRequest() async throws {
        try await enqueue(); online = true; lockDuringWrite = true
        await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty)
        XCTAssertTrue(vault.pendingItems.isEmpty); XCTAssertTrue(recovery.required)
        lockDuringWrite = false; await vault.unlock(password: TEST_PASSWORD); await vault.sync()
        XCTAssertTrue(vault.isUnlocked); XCTAssertFalse(vault.hasPendingChanges); XCTAssertEqual(writes, 1)
    }

    func testEditingPendingDraftCoalescesAndRejectsStaleEditor() async throws {
        try await enqueue()
        let first = try XCTUnwrap(vault.pendingItems.first)
        var changed = draft; changed.password = "public-corrected-password"
        let saved = await vault.savePendingLogin(changed, pending: first)
        XCTAssertTrue(saved); XCTAssertEqual(try store.load()?.changes.count, 1)
        XCTAssertEqual(vault.pendingItems.first?.item.password, changed.password)
        let stale = await vault.savePendingLogin(draft, pending: first)
        XCTAssertFalse(stale); XCTAssertEqual(vault.pendingItems.first?.item.password, changed.password)
        online = true; await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertEqual(vault.items.first?.password, changed.password)
    }

    func testQueueAccountBindingAndUnsupportedRecordsFailClosed() async throws {
        try await enqueue()
        let queue = try XCTUnwrap(store.load())
        XCTAssertThrowsError(try queue.validate(vault: cache(server, key: "different-wrapped-key")))
        var unsupported = server[0]; unsupported["type"] = 99
        XCTAssertThrowsError(try VaultPendingChanges.validatePayload(data(unsupported)))
        XCTAssertEqual(try store.load()?.changes.count, 1)
        var restricted = server[0]; restricted["reprompt"] = 1
        XCTAssertThrowsError(try VaultPendingChanges.validatePayload(data(restricted)))
        restricted = server[0]; restricted["organizationId"] = UUID().uuidString
        XCTAssertThrowsError(try VaultPendingChanges.validatePayload(data(restricted)))
    }

    func testTagsOfflineCoalesceSurviveRelaunchAndPublishWithoutPlaintext() async throws {
        var properties = EntryProperties(item: try XCTUnwrap(vault.items.first))
        try properties.setTags(["Orbit", "Laravel Cloud"])
        let saved = await vault.saveProperties(properties, itemID: itemID, revision: revision)
        XCTAssertNotNil(saved, vault.error ?? "")
        XCTAssertEqual(vault.displayItems.first?.tags, ["Orbit", "Laravel Cloud"])
        XCTAssertEqual(vault.items.first?.tags, [])
        let pending = try XCTUnwrap(vault.pendingItems.first)
        properties = EntryProperties(item: try XCTUnwrap(vault.displayItems.first))
        try properties.setTags(["Orbit", "Production"])
        let edited = await vault.savePendingProperties(properties, pending: pending)
        XCTAssertTrue(edited)
        XCTAssertEqual(try store.load()?.changes.count, 1)
        let diskText = String(decoding: try operationBytes(), as: UTF8.self)
        for name in ["Orbit", "Production", VaultTags.fieldName] { XCTAssertFalse(diskText.contains(name)) }
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault, focusedID: pending.id).environment(\.scenePhase, .active).environment(\.colorScheme, scheme), name: "Tags pending \(name)")
        }
        vault.lock(); XCTAssertTrue(vault.displayItems.isEmpty)
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.displayItems.first?.tags, ["Orbit", "Production"])
        online = true; await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first?.tags, ["Orbit", "Production"])
    }

    private func folderFixture(two: Bool = true, trashed: Bool = false) async throws -> VaultFolder {
        if two { _ = try await tagManagementFixture() }
        let id = "00000000-0000-0000-0000-000000000080"
        let encrypted = try sdk.vault().folders().encrypt(folder: FolderView(id: id, name: "Public project", revisionDate: .now))
        serverFolders = [["id": id, "name": encrypted.name]]
        for i in server.indices { server[i]["folderId"] = id }
        if trashed { server[server.count - 1]["deletedDate"] = revision }
        disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        return try XCTUnwrap(vault.folders.first)
    }

    private func addAttachment() throws {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: data(server[0]))
        let encrypted = try AttachmentUpload.encrypt(bytes: Data("public-file".utf8), name: "public.txt",
                                                     cipher: cipher.sdkValue(), client: sdk)
        server[0]["attachments"] = [["id": "public-attachment", "fileName": encrypted.attachment.fileName!,
                                     "key": encrypted.attachment.key!, "size": String(encrypted.contents.count),
                                     "url": "https://offline.invalid/old", "opaque": ["v": "original"]]]
    }

    private func renewAttachmentURL() {
        var attachments = server[0]["attachments"] as! [[String: Any]]
        attachments[0]["url"] = "https://offline.invalid/\(UUID())"
        server[0]["attachments"] = attachments
    }

    private func standaloneTrash(_ trash: Bool, changing key: String? = nil, after: Bool = false) async throws {
        try addAttachment()
        _ = try await folderFixture(two: false, trashed: !trash)
        let before = disk.sync
        func change() {
            renewAttachmentURL()
            guard let key else { return }
            var attachments = server[0]["attachments"] as! [[String: Any]]
            attachments[0][key] = key == "size" ? "999" : "different"
            server[0]["attachments"] = attachments
        }
        if after { renewAttachmentURL() } else { change() }
        afterWrite = { [unowned self] in
            if after { change() } else { self.renewAttachmentURL() }
        }
        defer { afterWrite = nil }
        online = true
        let saved = await vault.setTrashed(itemID: itemID, trashed: trash)
        XCTAssertEqual(saved, key == nil, vault.error ?? "")
        XCTAssertEqual(writes, key == nil || after ? 1 : 0)
        XCTAssertEqual(recovery.required, key != nil)
        XCTAssertEqual(vault.isUnlocked, key == nil)
        if key == nil {
            XCTAssertEqual((trash ? vault.trash : vault.items).map(\.id), [itemID])
            XCTAssertNotEqual(disk.sync, before)
        } else {
            XCTAssertEqual(disk.sync, before)
            XCTAssertTrue(vault.items.isEmpty && vault.trash.isEmpty)
        }
    }

    func testStandaloneTrashAcceptsRenewedURLs() async throws { try await standaloneTrash(true) }
    func testStandaloneRestoreAcceptsRenewedURLs() async throws { try await standaloneTrash(false) }
    func testStandaloneTrashRejectsChangedIDBeforeWrite() async throws {
        try await standaloneTrash(true, changing: "id")
    }
    func testStandaloneRestoreRejectsChangedSizeBeforeWrite() async throws {
        try await standaloneTrash(false, changing: "size")
    }
    func testStandaloneTrashRejectsChangedEncryptedNameAfterWrite() async throws {
        try await standaloneTrash(true, changing: "fileName", after: true)
    }
    func testStandaloneRestoreRejectsChangedKeyAfterWrite() async throws {
        try await standaloneTrash(false, changing: "key", after: true)
    }
    func testStandaloneRestoreRejectsChangedOpaqueMetadataAfterWrite() async throws {
        try await standaloneTrash(false, changing: "opaque", after: true)
    }

    func testFolderMoveAcceptsRenewedAttachmentURLsBeforeAndAfterWrite() async throws {
        try addAttachment()
        let folder = try await folderFixture(two: false)
        let preview = try vault.previewFolderDeletion(folder)
        renewAttachmentURL()
        afterWrite = { [unowned self] in renewAttachmentURL() }
        online = true
        let result = await vault.deleteFolder(preview, destination: .noFolder)
        XCTAssertTrue(result.deleted, result.issue ?? vault.error ?? "")
        XCTAssertEqual(writes, 2)
        XCTAssertEqual(vault.items.first?.attachments.first?.id, "public-attachment")
        XCTAssertFalse(vault.hasPendingChanges)
    }

    func testFolderTrashAcceptsRenewedAttachmentURLs() async throws {
        try addAttachment()
        let folder = try await folderFixture(two: false)
        let preview = try vault.previewFolderDeletion(folder)
        renewAttachmentURL()
        afterWrite = { [unowned self] in renewAttachmentURL() }
        online = true
        let result = await vault.deleteFolder(preview, destination: .trash)
        XCTAssertTrue(result.deleted, result.issue ?? vault.error ?? "")
        XCTAssertEqual(writes, 2)
        XCTAssertEqual(vault.trash.map(\.id), [itemID])
        XCTAssertFalse(vault.hasPendingChanges)
    }

    func testLostMoveResponseRecoversAfterAttachmentURLRenewalWithoutReplay() async throws {
        try addAttachment()
        let folder = try await folderFixture(two: false)
        online = true; lostReply = true
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        XCTAssertEqual(writes, 1); XCTAssertTrue(recovery.required)
        lostReply = false; renewAttachmentURL()
        await vault.unlock(password: TEST_PASSWORD); await vault.sync(force: true)
        XCTAssertEqual(writes, 2)
        XCTAssertNil(try store.load()); XCTAssertTrue(vault.folders.isEmpty)
        XCTAssertEqual(vault.items.map(\.id), [itemID])
    }

    func testFolderAndSharedChecksRejectRealAttachmentChanges() throws {
        try addAttachment()
        let original = try data(server[0])
        for key in ["id", "size", "fileName", "key", "opaque"] {
            var changed = server[0]
            var attachments = try XCTUnwrap(changed["attachments"] as? [[String: Any]])
            attachments[0]["url"] = "https://offline.invalid/renewed"
            attachments[0][key] = key == "size" ? "999" : "different"
            changed["attachments"] = attachments
            let raw = try data(changed)
            XCTAssertFalse(try PendingFolderDeletion.same(original, raw), key)
            XCTAssertFalse(try OrganizationEditing.sameCipher(original, raw), key)
        }
    }

    private func nearLimitFolder(_ destination: FolderEntryDestination) async throws {
        var third = server[0]
        third["id"] = UUID().uuidString
        server.append(third)
        try addAttachment()
        let folder = try await folderFixture()
        let staged = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: destination)
        XCTAssertNotNil(staged.id)
        let job = try XCTUnwrap(store.load()?.folderDeletions.first)
        XCTAssertEqual(job.members.count, 3)
        let size = try XCTUnwrap(store.load()).payloadSize
        await vault.stopFolderDeletion(job)
        XCTAssertNil(try store.load())

        // Admission counts encrypted payload bytes, independent of JSON framing.
        vault.lock()
        vault = session(limit: size - 1)
        await vault.unlock(password: TEST_PASSWORD)
        online = true
        let refused = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: destination)
        XCTAssertNil(refused.id)
        XCTAssertFalse(refused.deleted)
        XCTAssertEqual(refused.issue, VaultPendingChanges.full.localizedDescription)
        XCTAssertNil(try store.load())
        XCTAssertFalse(recovery.required)
        XCTAssertEqual(writes, 0)

        let limit = size
        var sizes: [Int] = []
        afterWrite = { [unowned self] in
            do {
                let size = try XCTUnwrap(store.load()).payloadSize
                sizes.append(size)
                XCTAssertLessThanOrEqual(size, limit)
                let current = try XCTUnwrap(store.load()?.folderDeletions.first)
                XCTAssertEqual(current.completed, writes - 1)
                for member in current.members where member.completed {
                    XCTAssertTrue(member.state.ciphers.isEmpty)
                    guard case .confirmed(let receipt) = member.state else { return XCTFail("Missing receipt") }
                    XCTAssertEqual(receipt.current.count, 32)
                    XCTAssertEqual(receipt.unfiled.count, 32)
                }
                // A renewed URL can be larger than the entire queue.
                if let i = server.firstIndex(where: { $0["id"] as? String == itemID }),
                   var files = server[i]["attachments"] as? [[String: Any]] {
                    files[0]["url"] = "https://offline.invalid/" + String(repeating: "x", count: limit)
                    server[i]["attachments"] = files
                }
                lostReply = writes == 3
            } catch { XCTFail(error.localizedDescription) }
        }
        defer { afterWrite = nil }
        vault.lock()
        vault = session(limit: limit)
        await vault.unlock(password: TEST_PASSWORD)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: destination)
        XCTAssertEqual(writes, 3)
        XCTAssertTrue(recovery.required)
        XCTAssertFalse(vault.isUnlocked)
        let interrupted = try XCTUnwrap(store.load()?.folderDeletions.first)
        XCTAssertEqual(interrupted.completed, 2)
        XCTAssertEqual(interrupted.effectiveState, .uncertain)
        lostReply = false
        vault = session(limit: limit)
        await vault.unlock(password: TEST_PASSWORD)
        await vault.sync(force: true)
        XCTAssertEqual(writes, 4)
        XCTAssertEqual(sizes.count, 4)
        XCTAssertTrue(zip(sizes, sizes.dropFirst()).allSatisfy { $0 > $1 })
        XCTAssertFalse(recovery.required)
        XCTAssertNil(try store.load())
        XCTAssertTrue(serverFolders.isEmpty)
        XCTAssertEqual(server.count, 3)
    }

    func testNearLimitFolderMovesCompactAndRecoverWithoutReplay() async throws {
        try await nearLimitFolder(.noFolder)
    }

    func testNearLimitFolderTrashCompactsAndRecoversWithoutReplay() async throws {
        try await nearLimitFolder(.trash)
    }

    func testCompactedReceiptConfirmsLostFolderDeleteAfterRelaunch() async throws {
        try addAttachment()
        let folder = try await folderFixture(two: false)
        online = true
        afterWrite = { [unowned self] in lostReply = writes == 2 }
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        afterWrite = nil
        XCTAssertTrue(recovery.required)
        XCTAssertEqual(writes, 2)
        XCTAssertEqual(try store.load()?.folderDeletions.first?.completed, 1)
        renewAttachmentURL()
        lostReply = false
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        await vault.sync(force: true)
        XCTAssertNil(try store.load())
        XCTAssertFalse(recovery.required)
        XCTAssertEqual(writes, 2)
        XCTAssertEqual(vault.trash.map(\.id), [itemID])
    }

    func testFolderReceiptChecksEveryFieldExceptExpectedTransitions() throws {
        try addAttachment()
        server[0]["folderId"] = UUID().uuidString
        let bytes = try data(server[0])
        let member = PendingFolderDeletion.Member(id: itemID, state: .confirmed(try .init(bytes)))
        renewAttachmentURL()
        XCTAssertTrue(try member.matches(data(server[0])))
        server[0]["folderId"] = NSNull()
        server[0]["revisionDate"] = "2026-10-13T00:00:00Z"
        XCTAssertFalse(try member.matches(data(server[0])))
        XCTAssertTrue(try member.matches(data(server[0]), afterDeletion: true))
        server[0]["opaqueFutureCiphertext"] = "different"
        XCTAssertFalse(try member.matches(data(server[0]), afterDeletion: true))
    }

    private func corruptMember(_ job: PendingFolderDeletion,
                               _ state: PendingFolderDeletion.FolderMemberState) -> PendingFolderDeletion {
        var members = job.members
        members[0].state = state
        return .init(id: job.id, folderID: job.folderID, encryptedName: job.encryptedName, destination: job.destination,
                     members: members, memberCount: members.count, editVersion: job.editVersion)
    }

    func testFolderEffectiveStateIncludesUncertainMemberWhenIsolated() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        var queue = try XCTUnwrap(store.load())
        var job = try XCTUnwrap(queue.folderDeletions.first)
        XCTAssertEqual(job.effectiveState, .queued)
        XCTAssertThrowsError(try job.transition(to: .uncertain))
        try job.submit(0)
        XCTAssertEqual(job.effectiveState, .uncertain)
        XCTAssertTrue(job.status.contains("not confirmed"))
        job = corruptMember(job, .submittedTrash(source: Data("damaged".utf8)))
        queue.folderDeletions = [job]
        try seed(queue) // Inject invalid disk data outside the validated writer.
        await vault.refreshPendingChanges()
        XCTAssertEqual(vault.isolatedPending.first?.state, .uncertain)
        XCTAssertEqual(vault.isolatedPending.first?.kind, .folder)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "Uncertain isolated folder \(name)")
        }
    }

    func testFolderDeletionKeepsEntriesAndOpaqueCiphertext() async throws {
        let folder = try await folderFixture()
        let original = server
        let preview = try vault.previewFolderDeletion(folder)
        XCTAssertEqual(preview.entries.count, 2); XCTAssertTrue(preview.canApply); XCTAssertEqual(writes, 0)
        online = true
        let result = await vault.deleteFolder(preview, destination: .noFolder)
        XCTAssertTrue(result.deleted, result.issue ?? vault.error ?? "")
        XCTAssertEqual(writes, 3); XCTAssertEqual(vault.items.count, 2); XCTAssertTrue(vault.folders.isEmpty)
        for old in original {
            let saved = try XCTUnwrap(server.first { $0["id"] as? String == old["id"] as? String })
            XCTAssertTrue(try PendingFolderDeletion.same(data(saved), data(old), ignoring: ["folderId", "revisionDate"]))
            XCTAssertTrue(saved["folderId"] is NSNull)
        }
        XCTAssertNil(try store.load()); XCTAssertFalse(recovery.required)
    }

    func testFolderDeletionOfflineTrashSurvivesRelaunch() async throws {
        let folder = try await folderFixture()
        let result = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        XCTAssertFalse(result.deleted); XCTAssertEqual(writes, 0); XCTAssertTrue(vault.hasPendingChanges)
        let bytes = try operationBytes()
        for plaintext in ["Public project", "Public offline login", "public-private-note", "public-old-password"] {
            XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains(plaintext))
        }
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.pendingFolders.count, 1)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 3); XCTAssertTrue(vault.items.isEmpty); XCTAssertEqual(vault.trash.count, 2)
        XCTAssertTrue(vault.folders.isEmpty); XCTAssertNil(try store.load())
    }

    func testFolderDeletionRejectsStaleLocalPreviewAndPendingEdits() async throws {
        let folder = try await folderFixture(two: false)
        let preview = try vault.previewFolderDeletion(folder)
        try await enqueue()
        XCTAssertFalse(try vault.previewFolderDeletion(folder).canApply)
        let result = await vault.deleteFolder(preview, destination: .noFolder)
        XCTAssertFalse(result.deleted); XCTAssertNil(result.id); XCTAssertEqual(writes, 0)
        XCTAssertTrue((try store.load()?.folderDeletions ?? []).isEmpty)
    }

    func testFolderDeletionRejectsNewServerMemberAndRenamedFolder() async throws {
        for rename in [false, true] {
            let folder = try await folderFixture(two: false)
            let preview = try vault.previewFolderDeletion(folder)
            if rename { serverFolders[0]["name"] = try sdk.vault().folders().encrypt(folder: FolderView(id: folder.id, name: "Renamed", revisionDate: .now)).name }
            else { var added = server[0]; added["id"] = UUID().uuidString; server.append(added) }
            online = true
            let result = await vault.deleteFolder(preview, destination: .trash)
            XCTAssertFalse(result.deleted); XCTAssertEqual(writes, 0)
            let job = try XCTUnwrap(try store.load()?.folderDeletions.first)
            XCTAssertEqual(job.state, .conflict)
            await vault.stopFolderDeletion(job)
        }
    }

    func testFolderDeletionReportsPartialAndDoesNotReplayUncertainWrite() async throws {
        let folder = try await folderFixture()
        online = true; failWriteNumber = 2
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        XCTAssertFalse(vault.isUnlocked); XCTAssertEqual(writes, 2); XCTAssertTrue(recovery.required)
        failWriteNumber = nil
        await vault.unlock(password: TEST_PASSWORD); await vault.sync(force: true)
        let job = try XCTUnwrap(try store.load()?.folderDeletions.first)
        XCTAssertEqual(job.completed, 1); XCTAssertEqual(job.members.filter { $0.state.submitted }.count, 1)
        XCTAssertEqual(writes, 2); XCTAssertEqual(vault.folders.count, 1)
        await vault.stopFolderDeletion(job)
        XCTAssertNil(try store.load())
        XCTAssertEqual(try vault.previewFolderDeletion(XCTUnwrap(vault.folders.first)).entries.count, 1)
    }

    func testFolderDeletionRecoversLostMemberReplyAndFinishes() async throws {
        let folder = try await folderFixture(two: false)
        online = true; lostReply = true
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        XCTAssertFalse(vault.isUnlocked); XCTAssertEqual(writes, 1)
        lostReply = false; await vault.unlock(password: TEST_PASSWORD); await vault.sync(force: true)
        XCTAssertEqual(writes, 2); XCTAssertTrue(vault.folders.isEmpty); XCTAssertEqual(vault.trash.count, 1)
        XCTAssertNil(try store.load())
    }

    func testFolderDeletionRecoversLostFolderReplyWithoutResending() async throws {
        let folder = try await folderFixture(two: false, trashed: true)
        online = true; lostReply = true
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        XCTAssertFalse(vault.isUnlocked); XCTAssertEqual(writes, 1)
        lostReply = false; await vault.unlock(password: TEST_PASSWORD); await vault.sync(force: true)
        XCTAssertEqual(writes, 1); XCTAssertNil(try store.load()); XCTAssertEqual(vault.trash.count, 1)
    }

    func testFolderRenameAfterFirstWriteStopsSecondMember() async throws {
        let folder = try await folderFixture()
        let renamed = try sdk.vault().folders().encrypt(folder: FolderView(id: folder.id, name: "Renamed", revisionDate: .now))
        let preview = try vault.previewFolderDeletion(folder)
        XCTAssertEqual(preview.entries.count, 2)
        online = true
        afterWrite = { [unowned self] in if writes == 1 { serverFolders[0]["name"] = renamed.name } }
        let result = await vault.deleteFolder(preview, destination: .noFolder)
        XCTAssertFalse(result.deleted)
        XCTAssertEqual(result.completed, 1)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(server.filter { $0["folderId"] as? String == folder.id }.count, 1)
        let job = try XCTUnwrap(store.load()?.folderDeletions.first)
        XCTAssertEqual(job.state, .conflict)
        XCTAssertEqual(job.completed, 1)
        XCTAssertFalse(vault.hasPublishablePendingChanges)
    }

    func testFolderDeletionStopsWhenLaterEntryChanges() async throws {
        let folder = try await folderFixture()
        online = true
        afterWrite = { [self] in
            if writes == 1 {
                let i = server.firstIndex { $0["folderId"] as? String == folder.id }!
                server[i]["revisionDate"] = "2026-10-13T09:00:00Z"
            }
        }
        let result = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        XCTAssertFalse(result.deleted); XCTAssertEqual(result.completed, 1); XCTAssertEqual(writes, 1)
        XCTAssertEqual(try store.load()?.folderDeletions.first?.state, .conflict)
        XCTAssertEqual(vault.folders.count, 1)
    }

    func testFolderDeletionEmptyAndRestrictedEntries() async throws {
        let folder = try await folderFixture(two: false)
        server[0]["reprompt"] = 1; disk = try cache(server)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let blocked = try vault.previewFolderDeletion(folder)
        XCTAssertFalse(blocked.canApply); XCTAssertEqual(blocked.entries[0].name, "Restricted entry")
        server = []; disk = try cache(server)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        online = true
        let result = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        XCTAssertTrue(result.deleted, result.issue ?? ""); XCTAssertEqual(writes, 1)
    }

    func testFolderDeletionQueueSchemaAccountAndSignoutGuards() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        let queue = try XCTUnwrap(try store.load())
        XCTAssertEqual(queue.account.version, 1); XCTAssertTrue(queue.changes.isEmpty); XCTAssertFalse(queue.isEmpty)
        XCTAssertThrowsError(try queue.validate(vault: cache(server, key: "different-key")))
        await vault.signOut()
        XCTAssertTrue(vault.isUnlocked); XCTAssertNotNil(try store.load())
        vault.lock(); XCTAssertTrue(vault.pendingFolders.isEmpty)
    }

    func testFolderDeletionRejectsChangedCiphertextEvenAtSameRevision() async throws {
        let folder = try await folderFixture(two: false)
        let preview = try vault.previewFolderDeletion(folder)
        server[0]["opaqueFutureCiphertext"] = server[0]["name"]
        online = true
        let result = await vault.deleteFolder(preview, destination: .trash)
        XCTAssertFalse(result.deleted); XCTAssertEqual(writes, 0)
        XCTAssertEqual(try store.load()?.folderDeletions.first?.state, .conflict)
    }

    func testFolderDeletionRejectsLockedPreviewAndPreservesLegacyQueue() async throws {
        let folder = try await folderFixture(two: false)
        let preview = try vault.previewFolderDeletion(folder)
        vault.lock()
        let result = await vault.deleteFolder(preview, destination: .noFolder)
        XCTAssertNil(result.id); XCTAssertFalse(result.deleted); XCTAssertNil(try store.load()); XCTAssertEqual(writes, 0)
        var legacy = try VaultPendingChanges(vault: disk)
        legacy.changes = [.init(id: UUID(), kind: .update(itemID: itemID, revision: revision), payload: try data(server[0]))]
        try seed(legacy)
        XCTAssertEqual(try store.load()?.account.version, 1)
    }

    func testFolderDeletionLocksIfAccountChangesDuringWrite() async throws {
        let folder = try await folderFixture()
        online = true
        afterWrite = { [self] in serverAccountID = "00000000-0000-0000-0000-000000000099" }
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        XCTAssertFalse(vault.isUnlocked); XCTAssertEqual(writes, 1); XCTAssertTrue(recovery.required)
        XCTAssertEqual(try store.load()?.folderDeletions.first?.members.filter { $0.state.submitted }.count, 1)
    }

    func testFolderDeletionPublicLayouts() async throws {
        let folder = try await folderFixture()
        let preview = try vault.previewFolderDeletion(folder)
        let empty = FolderDeletionPreview(session: preview.session, folder: folder, entries: [])
        let mixed = FolderDeletionPreview(session: preview.session, folder: folder, entries: [preview.entries[0],
            .init(id: "trashed", name: "Older public note", source: preview.entries[0].source, alreadyTrashed: true, issue: nil)])
        let blocked = FolderDeletionPreview(session: preview.session, folder: folder, entries: [
            .init(id: itemID, name: "Restricted entry", source: preview.entries[0].source, alreadyTrashed: false, issue: "Sync or resolve this entry's pending edit first.")])
        #if os(iOS)
        // Keep one window for the whole sequence. Each preview needs a fresh
        // SwiftUI identity so its destination and result don't carry over.
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let previous = scene.windows.first(where: \.isKeyWindow)
        let window = UIWindow(windowScene: scene)
        let host = UIHostingController(rootView: AnyView(EmptyView()))
        window.rootViewController = host
        window.makeKeyAndVisible()
        defer {
            window.isHidden = true
            window.rootViewController = nil
            previous?.makeKey()
        }
        let renderer = UIGraphicsImageRenderer(bounds: window.bounds)
        #endif

        func snapshot<V: View>(_ content: V, name: String) async throws {
            #if os(iOS)
            host.rootView = AnyView(content.environment(\.scenePhase, .active).unredacted().id(name))
            window.layoutIfNeeded()
            try await Task.sleep(for: .milliseconds(200))
            let png = renderer.pngData { _ in
                XCTAssertTrue(window.drawHierarchy(in: window.bounds, afterScreenUpdates: false), name)
            }
            let attachment = XCTAttachment(data: png, uniformTypeIdentifier: "public.png")
            attachment.name = name
            attachment.lifetime = .keepAlways
            add(attachment)
            #else
            try await captureMoreTypes(content, name: name)
            #endif
        }

        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            func capture<V: View>(_ view: V, _ title: String) async throws {
                try await snapshot(view.environment(\.colorScheme, scheme), name: "Folder deletion \(title) \(name)")
            }
            try await capture(FoldersView(vault: vault), "folders")
            try await capture(FolderEditorView(vault: vault, folder: folder), "editor")
            try await capture(FolderDeletionView(vault: vault, preview: preview), "keep")
            try await capture(FolderDeletionView(vault: vault, preview: preview, destination: .trash), "trash")
            try await capture(FolderDeletionView(vault: vault, preview: empty), "empty")
            try await capture(FolderDeletionView(vault: vault, preview: mixed), "includes trash")
            try await capture(FolderDeletionView(vault: vault, preview: blocked), "blocked")
            try await capture(FolderDeletionView(vault: vault, preview: preview, result: .init(id: nil, completed: 2, total: 2, deleted: true, issue: nil)), "done")
            try await capture(FolderDeletionView(vault: vault, preview: preview, result: .init(id: preview.id, completed: 1, total: 2, deleted: false, issue: PendingFolderDeletion.changed.localizedDescription)), "partial")
            try await capture(FolderDeletionView(vault: vault, preview: preview, result: .init(id: nil, completed: 0, total: 2, deleted: false, issue: PendingFolderDeletion.changed.localizedDescription)), "stale")
        }
        _ = await vault.deleteFolder(preview, destination: .noFolder)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await snapshot(PendingChangesView(vault: vault).environment(\.colorScheme, scheme), name: "Folder deletion pending \(name)")
        }
        var queue = try XCTUnwrap(try store.load())
        for state in [VaultPendingChanges.Change.State.conflict, .uncertain] {
            try queue.folderDeletions[0].transition(to: state == .uncertain ? .queued : state)
            if state == .uncertain { try queue.folderDeletions[0].submit(0) }
            try seed(queue); await vault.refreshPendingChanges()
            for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
                try await snapshot(PendingChangesView(vault: vault).environment(\.colorScheme, scheme), name: "Folder deletion pending \(state.rawValue) \(name)")
            }
        }
    }

    private func tagManagementFixture() async throws -> Set<String> {
        var second = draft; second.name = "Second public login"
        let payload = try await LoginDraft.payload(raw: nil, draft: second, client: sdk)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        object["id"] = "00000000-0000-0000-0000-000000000072"; object["revisionDate"] = revision
        server.append(object); disk = try cache(server)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        return Set(vault.items.map(\.id))
    }

    func testTagManagementOfflineRenameMergeRemovePreservesEntriesAndPublishes() async throws {
        let ids = try await tagManagementFixture()
        let preview = try vault.previewTags(.assign("Orbit", ids))
        XCTAssertEqual(preview.changed.count, 2); XCTAssertNil(try store.load()); XCTAssertEqual(writes, 0)
        let assigned = await vault.applyTags(preview); XCTAssertTrue(assigned.complete, assigned.issue ?? "")
        let renamed = await vault.applyTags(try vault.previewTags(.rename("Orbit", "Project")))
        XCTAssertTrue(renamed.complete, renamed.issue ?? "")
        let other = await vault.applyTags(try vault.previewTags(.assign("Platform", ids)))
        XCTAssertTrue(other.complete)
        XCTAssertThrowsError(try vault.previewTags(.rename("Project", "Platform")))
        let merged = await vault.applyTags(try vault.previewTags(.merge("Project", "Platform")))
        XCTAssertTrue(merged.complete)
        XCTAssertTrue(vault.displayItems.allSatisfy { $0.tags == ["Platform"] })
        XCTAssertEqual(try store.load()?.changes.count, 2)
        let text = String(decoding: try operationBytes(), as: UTF8.self)
        for name in ["Orbit", "Project", "Platform", VaultTags.fieldName] { XCTAssertFalse(text.contains(name)) }
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(Set(vault.displayItems.map(\.id)), ids)
        XCTAssertTrue(vault.displayItems.allSatisfy { $0.tags == ["Platform"] })
        online = true; await vault.sync()
        XCTAssertEqual(writes, 2); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertTrue(vault.items.allSatisfy { $0.tags == ["Platform"] })
        online = false; await vault.sync(force: true)
        let removed = await vault.applyTags(try vault.previewTags(.remove("Platform")))
        XCTAssertTrue(removed.complete)
        XCTAssertEqual(Set(vault.displayItems.map(\.id)), ids)
        XCTAssertTrue(vault.displayItems.allSatisfy { $0.tags.isEmpty })
        online = true; await vault.sync()
        XCTAssertEqual(writes, 4); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(Set(vault.items.map(\.id)), ids)
        XCTAssertTrue(vault.items.allSatisfy { $0.tags.isEmpty && $0.password != nil })
    }

    func testTagManagementStalePreviewRejectsAllBeforeWriting() async throws {
        let ids = try await tagManagementFixture()
        let saved = await vault.applyTags(try vault.previewTags(.assign("Orbit", ids)))
        XCTAssertTrue(saved.complete)
        let preview = try vault.previewTags(.rename("Orbit", "New"))
        let pending = try XCTUnwrap(vault.pendingItems.last)
        var properties = EntryProperties(item: pending.item); properties.favorite.toggle()
        let updated = await vault.savePendingProperties(properties, pending: pending); XCTAssertTrue(updated)
        let rejected = await vault.applyTags(preview)
        XCTAssertEqual(rejected.completed, 0); XCTAssertNotNil(rejected.issue)
        XCTAssertTrue(vault.displayItems.allSatisfy { $0.tags == ["Orbit"] })
        let unlockedPreview = try vault.previewTags(.remove("Orbit"))
        vault.lock(); await vault.unlock(password: TEST_PASSWORD)
        let relocked = await vault.applyTags(unlockedPreview)
        XCTAssertEqual(relocked.completed, 0); XCTAssertNotNil(relocked.issue)
    }

    func testTagManagementPartialOnlineFailureStopsAndCanBeReviewedAgain() async throws {
        let ids = try await tagManagementFixture()
        online = true; await vault.sync()
        let preview = try vault.previewTags(.assign("Orbit", ids))
        let second = try XCTUnwrap(preview.changed.last?.id)
        let index = try XCTUnwrap(server.firstIndex { $0["id"] as? String == second })
        server[index]["revisionDate"] = "2026-10-12T03:00:00Z"
        let result = await vault.applyTags(preview)
        XCTAssertEqual(result.completed, 1); XCTAssertEqual(result.total, 2); XCTAssertNotNil(result.issue)
        XCTAssertEqual(writes, 1)
        await vault.sync(force: true)
        let remaining = try vault.previewTags(.assign("Orbit", ids))
        XCTAssertEqual(remaining.changed.count, 1); XCTAssertEqual(remaining.skipped.count, 1)
        let retried = await vault.applyTags(remaining)
        XCTAssertTrue(retried.complete, retried.issue ?? ""); XCTAssertEqual(writes, 2)
    }

    func testTagManagementOfflineBatchKeepsConflictForReview() async throws {
        let ids = try await tagManagementFixture()
        let result = await vault.applyTags(try vault.previewTags(.assign("Orbit", ids)))
        XCTAssertTrue(result.complete)
        server[0]["revisionDate"] = "2026-10-12T03:00:00Z"
        online = true; await vault.sync()
        XCTAssertEqual(vault.pendingItems.count, 1)
        let pending = try XCTUnwrap(vault.pendingItems.first)
        XCTAssertEqual(pending.state, .conflict)
        let preview = try vault.previewTags(.remove("Orbit"))
        XCTAssertEqual(preview.skipped.count, 1)
        let review = try vault.conflictReview(for: pending)
        XCTAssertTrue(review.differences.contains(.tags))
        var selected = choices(review); selected[.tags] = .local
        let resolved = await vault.resolveConflict(review, choices: selected); XCTAssertTrue(resolved)
        await vault.sync()
        XCTAssertFalse(vault.hasPendingChanges); XCTAssertEqual(vault.items.count, 2)
        XCTAssertTrue(vault.items.allSatisfy { $0.tags == ["Orbit"] })
    }

    func testTagManagementUncertainWriteStopsWithoutRetryingBatch() async throws {
        let ids = try await tagManagementFixture()
        online = true; await vault.sync()
        let preview = try vault.previewTags(.assign("Orbit", ids))
        lostReply = true
        let result = await vault.applyTags(preview)
        XCTAssertFalse(result.complete); XCTAssertEqual(result.completed, 0)
        XCTAssertEqual(writes, 1); XCTAssertTrue(recovery.required)
        XCTAssertFalse(vault.isUnlocked)
        let retry = await vault.applyTags(preview)
        XCTAssertEqual(retry.completed, 0); XCTAssertEqual(writes, 1)
    }

    func testTagManagementPreviewPreservesReadOnlyAndProtectedEntries() async throws {
        let ids = try await tagManagementFixture()
        server[0]["edit"] = false; server[1]["reprompt"] = 1
        vault.lock(); disk = try cache(server); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let preview = try vault.previewTags(.assign("Orbit", ids))
        XCTAssertEqual(preview.changed.count, 0); XCTAssertEqual(preview.skipped.count, 1)
        XCTAssertEqual(preview.skipped.first?.issue, "Read-only entry")
        let result = await vault.applyTags(preview)
        XCTAssertEqual(result.completed, 0); XCTAssertEqual(writes, 0); XCTAssertNil(try store.load())
    }

    func testTagManagementPublicLayouts() async throws {
        let ids = try await tagManagementFixture()
        let assigned = await vault.applyTags(try vault.previewTags(.assign("Orbit", ids))); XCTAssertTrue(assigned.complete)
        let other = await vault.applyTags(try vault.previewTags(.assign("Laravel Cloud", [itemID]))); XCTAssertTrue(other.complete)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            func capture<V: View>(_ view: V, _ title: String) async throws {
                try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "Tag management \(title) \(name)")
            }
            try await capture(TagFilterView(vault: vault, filter: .constant(VaultTagFilter())), "filter entry point")
            try await capture(TagManagementView(vault: vault), "list")
            try await capture(TagOperationEditor(vault: vault, tag: "Orbit"), "rename")
            try await capture(TagOperationEditor(vault: vault, tag: "Orbit", action: .merge), "merge")
            try await capture(TagOperationEditor(vault: vault, tag: "Orbit", action: .remove), "delete")
            try await capture(TagAssignmentView(vault: vault), "assignment")
            for operation in [VaultTagOperation.rename("Orbit", "Project"), .merge("Orbit", "Laravel Cloud"), .remove("Orbit"), .assign("Production", ids)] {
                let preview = try vault.previewTags(operation)
                try await capture(TagChangePreviewView(vault: vault, preview: preview), operation.title)
            }
            let preview = try vault.previewTags(.remove("Orbit"))
            try await capture(TagChangePreviewView(vault: vault, preview: preview,
                initialResult: VaultTagResult(completed: 1, total: 2, issue: "An entry changed since the preview. Review the remaining entries again.")), "partial result")
            try await capture(TagChangePreviewView(vault: vault, preview: preview,
                initialResult: VaultTagResult(completed: 2, total: 2, issue: nil)), "success result")
            let empty = try vault.previewTags(.assign("Orbit", ids))
            try await capture(TagChangePreviewView(vault: vault, preview: empty), "unchanged")
        }
    }

    func testTagConflictChoicePreservesServerCustomFields() async throws {
        let original = try XCTUnwrap(vault.items.first)
        var local = EntryProperties(item: original)
        try local.setTags(["Orbit", "Local"])
        let saved = await vault.saveProperties(local, itemID: itemID, revision: revision)
        XCTAssertNotNil(saved)
        var remote = EntryProperties(item: original)
        remote.fields.append(CustomFieldDraft(name: "Remote field", value: "Remote value", type: .hidden))
        try remote.setTags(["Server"])
        let payload = try await EntryProperties.payload(raw: data(server[0]), draft: remote, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        XCTAssertEqual(Set(review.differences), [.tags, .fields])
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(ConflictReviewView(vault: vault, review: review).environment(\.colorScheme, scheme), name: "Tags conflict \(name)")
        }
        var selected = choices(review); selected[.tags] = .local
        let resolved = await vault.resolveConflict(review, choices: selected)
        XCTAssertTrue(resolved, vault.error ?? "")
        XCTAssertEqual(vault.displayItems.first?.tags, ["Orbit", "Local"])
        XCTAssertEqual(vault.displayItems.first?.fieldsWithoutTags.first?.value, "Remote value")
        await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first?.tags, ["Orbit", "Local"])
        XCTAssertEqual(vault.items.first?.fieldsWithoutTags.first?.value, "Remote value")
    }

    func testOfflineFieldsAppearImmediatelyAndFurtherEditsReplaceTheSameChange() async throws {
        let original = try XCTUnwrap(vault.items.first)
        var properties = EntryProperties(item: original)
        properties.fields.append(CustomFieldDraft(name: "Public field", value: "Local field value"))
        let saved = await vault.saveProperties(properties, itemID: itemID, revision: revision)
        XCTAssertNotNil(saved, vault.error ?? "")
        XCTAssertEqual(vault.displayItems.first?.fields.first?.value, "Local field value")
        XCTAssertTrue(vault.items.first!.fields.isEmpty)
        XCTAssertEqual(vault.displayItems.count, 1)
        let pending = try XCTUnwrap(vault.pendingChange(for: itemID))
        properties = EntryProperties(item: try XCTUnwrap(vault.displayItems.first))
        properties.fields[0].value = "Corrected local value"
        let edited = await vault.savePendingProperties(properties, pending: pending)
        XCTAssertTrue(edited, vault.error ?? "")
        XCTAssertEqual(vault.displayItems.first?.fields.first?.value, "Corrected local value")
        XCTAssertEqual(try store.load()?.changes.count, 1)
        vault.lock(); XCTAssertTrue(vault.displayItems.isEmpty)
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.displayItems.first?.fields.first?.value, "Corrected local value")
        let encoded = String(decoding: try XCTUnwrap(store.load()?.changes.first?.payload), as: UTF8.self)
        XCTAssertFalse(encoded.contains("Corrected local value"))
        online = true; await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.displayItems.first?.fields.first?.value, "Corrected local value")
        XCTAssertEqual(vault.items.first?.fields.first?.value, "Corrected local value")
    }

    func testLocalPresentationSupportsSearchCreationDiscardAndKeepsAutoFillConfirmed() async throws {
        try await enqueue(existing: false)
        let pending = try XCTUnwrap(vault.pendingItems.first)
        XCTAssertEqual(vault.displayItems.count, 2); XCTAssertEqual(vault.items.count, 1)
        XCTAssertTrue(vault.canReveal(pending.item)); XCTAssertTrue(vault.canEditDisplayedItem(pending.item))
        XCTAssertTrue(vault.displayItems.contains { $0.id == pending.item.id && VaultSearch.matches($0, query: "public@example.com") })
        XCTAssertNil(try vault.verificationCode(itemID: pending.item.id, at: Date(timeIntervalSince1970: 100)))
        XCTAssertNotNil(try vault.displayedVerificationCode(itemID: pending.item.id, at: Date(timeIntervalSince1970: 100)))
        await vault.discardPendingChange(pending.snapshot)
        XCTAssertEqual(vault.displayItems.count, 1)
        try await enqueue()
        XCTAssertEqual(vault.displayItems.first?.password, draft.password)
        await vault.discardPendingChange(try XCTUnwrap(vault.pendingItems.first).snapshot)
        XCTAssertEqual(vault.displayItems.first?.password, "public-old-password")
    }

    func testServerRepromptCannotBeBypassedUsingLocalPresentation() async throws {
        try await enqueue()
        server[0]["reprompt"] = 1; online = true
        await vault.sync()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        XCTAssertEqual(pending.state, .conflict)
        XCTAssertFalse(vault.canReviewPending(pending)); XCTAssertFalse(vault.canReveal(pending.item))
        XCTAssertTrue(try XCTUnwrap(vault.displayItems.first).requiresMasterPassword)
        XCTAssertEqual(vault.displayItems.first?.password, "public-old-password")
        XCTAssertEqual(writes, 0)
    }

    func testCodeSaveRejectsPendingAndRestrictedItemsBeforeNetworkAccess() async throws {
        let setup = try OTPSetup(url: URL(string: "otpauth://totp/Public?secret=JBSWY3DPEHPK3PXP")!)
        try await enqueue(); online = true
        let pending = try XCTUnwrap(store.load()).changes.first!.payload
        let result = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(try XCTUnwrap(vault.items.first), in: vault.sessionGeneration))
        XCTAssertFalse(result); XCTAssertEqual(writes, 0)
        XCTAssertEqual(try store.load()?.changes.first?.payload, pending)
        await vault.discardPendingChange(try XCTUnwrap(vault.pendingItems.first).snapshot)
        var item = try XCTUnwrap(vault.items.first)
        item.serverAllowsEdit = false; vault.items = [item]
        let restricted = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(item, in: vault.sessionGeneration))
        XCTAssertFalse(restricted); XCTAssertEqual(writes, 0)
        item = VaultItem(id: itemID, name: "Protected public login", username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: true, isLogin: true); vault.items = [item]
        let protected = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(item, in: vault.sessionGeneration))
        XCTAssertFalse(protected); XCTAssertEqual(writes, 0)
    }

    func testCodeSaveRejectsFreshServerPermissionsAndArchivedState() async throws {
        online = true
        let setup = try OTPSetup(url: URL(string: "otpauth://totp/Public?secret=JBSWY3DPEHPK3PXP")!)
        let original = server[0]
        let restrictions: [(String, Any)] = [("edit", false), ("viewPassword", false), ("archivedDate", "2026-10-14T00:00:00Z")]
        for (field, value) in restrictions {
            server[0] = original; server[0][field] = value
            let result = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(try XCTUnwrap(vault.items.first), in: vault.sessionGeneration))
            XCTAssertFalse(result, field); XCTAssertEqual(writes, 0); XCTAssertFalse(recovery.required)
            XCTAssertTrue(vault.isUnlocked)
        }
    }

    private func reviewSafariUpdate(_ broker: SafariCredentialBroker) async throws -> SafariFillRequest {
        var request = SafariFillRequest(id: UUID().uuidString, action: "stage-save", url: draft.websites,
                                        tab: 1, document: UUID().uuidString, mode: "save",
                                        username: draft.username, password: draft.password)
        let staged = await broker.handle(request)
        request.action = "review-save"; request.token = try XCTUnwrap(staged.token)
        request.username = nil; request.password = nil
        let review = await broker.handle(request)
        XCTAssertEqual(review.status, "save-review")
        XCTAssertEqual(review.suggestions?.map(\.id), [itemID])
        request.action = "save"; request.itemID = itemID
        return request
    }

    func testSafariUpdateExpiresWhenDesktopAdoptsChangedLoginWithSameID() async throws {
        online = true
        let broker = SafariCredentialBroker(vault: vault)
        let request = try await reviewSafariUpdate(broker)
        var edited = draft; edited.password = "separately-edited"
        let payload = try await LoginDraft.payload(raw: data(server[0]), draft: edited, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        await vault.sync(force: true)
        XCTAssertEqual(vault.items.first?.password, edited.password)
        XCTAssertTrue(vault.canReleaseCredentials())
        let stale = await broker.handle(request)
        XCTAssertEqual(stale.status, "expired")
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(vault.items.first?.password, edited.password)
        let reviewed = try await reviewSafariUpdate(broker)
        let saved = await broker.handle(reviewed)
        XCTAssertEqual(saved.status, "saved", saved.message ?? "")
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.items.first?.password, draft.password)
    }

    func testSafariUpdateExpiresOnServerOnlyConflictAndCannotBeReplayed() async throws {
        online = true
        let broker = SafariCredentialBroker(vault: vault)
        let request = try await reviewSafariUpdate(broker)
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        let conflict = await broker.handle(request)
        XCTAssertEqual(conflict.status, "expired")
        server[0]["revisionDate"] = revision
        let replay = await broker.handle(request)
        XCTAssertEqual(replay.status, "expired")
        XCTAssertEqual(writes, 0)
        XCTAssertFalse(recovery.required)
    }

    func testPasswordUpdateRequiresBothReviewedRevisionsAndCurrentSharedFile() async throws {
        online = true
        let item = try XCTUnwrap(vault.items.first)
        let choice = PasswordSaveChoice(accessRevision: vault.accessRevision, item: item)
        let request = PasswordSaveRequest(service: draft.websites, username: draft.username, password: draft.password)
        var otherRevision = item; otherRevision.cipherRevision = "2026-10-10T00:00:00Z"
        let mismatched = await vault.savePassword(request, choice: .init(accessRevision: vault.accessRevision, item: otherRevision))
        XCTAssertFalse(mismatched)
        let previous = disk
        disk = try cache([])
        let staleDisk = await vault.savePassword(request, choice: choice, explicitSelection: true)
        XCTAssertFalse(staleDisk)
        disk = previous
        vault.items = [item]
        XCTAssertNotEqual(choice.accessRevision, vault.accessRevision)
        let staleSelection = await vault.savePassword(request, choice: choice, explicitSelection: true)
        XCTAssertFalse(staleSelection)
        XCTAssertEqual(writes, 0)
        XCTAssertFalse(recovery.required)
    }

    private func installMixedWebsites() async throws -> [[String: Any]] {
        var login = try XCTUnwrap(server[0]["login"] as? [String: Any])
        let first = try XCTUnwrap((login["uris"] as? [[String: Any]])?.first)
        var empty = draft; empty.username = ""
        let payload = try await LoginDraft.payload(raw: data(server[0]), draft: empty, client: sdk)
        let source = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        let encryptedEmpty = try XCTUnwrap(source.login?.username)
        var records: [[String: Any]] = [
            ["uri": NSNull(), "match": 0, "future": "keep"],
            ["uri": encryptedEmpty, "match": 2],
        ]
        for mode in [3, 1, 5, 999, -7] {
            var row = first; row["match"] = mode; row["opaque"] = mode
            records.append(row)
        }
        login["uris"] = records; server[0]["login"] = login
        vault.lock(); disk = try cache(server)
        return records
    }

    func testRegularLoginEditPreservesEveryEncryptedWebsiteAndRawPolicy() async throws {
        let records = try await installMixedWebsites()
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first)
        var changed = draft
        changed.name = "Renamed login"
        changed.properties = EntryProperties(item: item)
        changed.websiteRows = LoginDraft.WebsiteRow.rows(item)
        XCTAssertEqual(changed.websiteRows?.count, 5)
        online = true
        let saved = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertFalse(recovery.required)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.items.first?.name, changed.name)
        XCTAssertEqual(vault.items.first?.rawURIMatches, [0, 2, 3, 1, 5, 999, -7])
        let result = try XCTUnwrap((server[0]["login"] as? [String: Any])?["uris"] as? [[String: Any]])
        XCTAssertEqual(NSArray(array: result), NSArray(array: records))
    }

    func testRegularLoginUpdatesOnlySelectedWebsiteAfterBlankRecords() async throws {
        let records = try await installMixedWebsites()
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first)
        var rows = LoginDraft.WebsiteRow.rows(item)
        let index = try XCTUnwrap(rows.indices.last)
        var changed = draft
        online = true
        rows[index].address = " "
        changed.websiteRows = rows
        let cleared = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertFalse(cleared)
        XCTAssertEqual(writes, 0)
        XCTAssertFalse(recovery.required)

        rows[index].address = "https://changed.example.org"
        rows.append(.init(address: "https://new.example.org"))
        changed.websiteRows = rows
        let saved = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertFalse(recovery.required)
        let result = try XCTUnwrap((server[0]["login"] as? [String: Any])?["uris"] as? [[String: Any]])
        XCTAssertEqual(result.count, records.count + 1)
        XCTAssertEqual(NSArray(array: Array(result.prefix(records.count - 1))), NSArray(array: Array(records.dropLast())))
        XCTAssertEqual(result.dropLast().last?["opaque"] as? Int, -7)
        XCTAssertEqual(vault.items.first?.rawURIMatches, [0, 2, 3, 1, 5, 999, -7, nil])
        XCTAssertEqual(vault.items.first?.uris.suffix(2).compactMap(\.uri), ["https://changed.example.org", "https://new.example.org"])
    }

    func testOfflineLoginDeletesOnlySelectedWebsiteAndPublishesCanonicalKey() async throws {
        var records = try await installMixedWebsites()
        // Put a blank between duplicates, after the row being deleted.
        records.insert(records.remove(at: 1), at: 2)
        var login = try XCTUnwrap(server[0]["login"] as? [String: Any])
        login["uris"] = records; server[0]["login"] = login
        disk = try cache(server); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        var rows = LoginDraft.WebsiteRow.rows(try XCTUnwrap(vault.items.first))
        XCTAssertEqual(rows.count, 5)
        rows.removeFirst()
        var changed = draft
        changed.websiteRows = rows
        changed.totp = "jbsw-y3dp ehpk-3pxp-aa======"
        let queued = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertTrue(queued, vault.error ?? "")
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(vault.pendingItems.first?.item.totp, "JBSWY3DPEHPK3PXPAA")
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertFalse(recovery.required)
        XCTAssertEqual(vault.items.first?.totp, "JBSWY3DPEHPK3PXPAA")
        records.remove(at: 1)
        let result = try XCTUnwrap((server[0]["login"] as? [String: Any])?["uris"] as? [[String: Any]])
        XCTAssertEqual(NSArray(array: result), NSArray(array: records))
    }

    func testExplicitAutoFillUpdateKeepsEveryEncryptedWebsiteAndRawPolicy() async throws {
        let records = try await installMixedWebsites()
        vault = session(readScope: .autoFill(recordID: nil))
        await vault.unlock(password: TEST_PASSWORD)
        online = true
        for website in ["https://added.example.org", "https://example.com"] {
            let request = PasswordSaveRequest(service: website, username: "new-user", password: "new-public-password")
            let choice = PasswordSaveChoice(accessRevision: vault.accessRevision, item: try XCTUnwrap(vault.items.first))
            let saved = await vault.savePassword(request, choice: choice, explicitSelection: true)
            XCTAssertTrue(saved, vault.error ?? "")
            let result = try XCTUnwrap((server[0]["login"] as? [String: Any])?["uris"] as? [[String: Any]])
            XCTAssertEqual(result.count, records.count + 1)
            XCTAssertEqual(NSArray(array: Array(result.prefix(records.count))), NSArray(array: records))
            XCTAssertTrue(result.last?["match"] is NSNull)
            XCTAssertEqual(vault.items.first?.uris.last?.uri, "https://added.example.org")
            XCTAssertEqual(vault.items.first?.rawURIMatches, [0, 2, 3, 1, 5, 999, -7, nil])
        }
        XCTAssertEqual(writes, 2)
    }

    func testUnicodePasswordChangeWritesOnceAndPreservesExactHistory() async throws {
        let composed = "caf\u{00E9}", decomposed = "cafe\u{0301}"
        XCTAssertEqual(composed, decomposed)
        XCTAssertFalse(ExactPassword.equal(nil, ""))
        XCTAssertTrue(ExactPassword.equal(nil, nil))
        var initial = draft
        initial.password = composed
        var edited = initial
        edited.password = decomposed
        XCTAssertNotEqual(initial, edited)
        let bytes = try await LoginDraft.payload(raw: data(server[0]), draft: initial, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        disk = try cache(server)
        vault.lock()
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        online = true
        let previous = try XCTUnwrap(vault.items.first)
        let request = PasswordSaveRequest(service: draft.websites, username: draft.username, password: decomposed)
        let saved = await vault.savePassword(request, choice: .init(accessRevision: vault.accessRevision, item: previous))
        XCTAssertTrue(saved, vault.error ?? "")
        XCTAssertEqual(writes, 1)
        let updated = try XCTUnwrap(vault.items.first)
        XCTAssertTrue(VaultConflict.Field.password.differs(previous, updated))
        XCTAssertEqual(Data(try XCTUnwrap(updated.password).utf8), Data(decomposed.utf8))
        XCTAssertEqual(Data(try XCTUnwrap(updated.passwordHistory.first?.password).utf8), Data(composed.utf8))
        let repeated = await vault.savePassword(request, choice: .init(accessRevision: vault.accessRevision, item: updated))
        XCTAssertTrue(repeated, vault.error ?? "")
        XCTAssertEqual(writes, 1)
    }

    private func hiddenFieldEdit() async throws -> LoginDraft {
        var properties = EntryProperties()
        properties.fields = [.init(name: "Public secret", value: "caf\u{00E9}", type: .hidden)]
        let original = try await EntryProperties.payload(raw: data(server[0]), draft: properties, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: original) as? [String: Any])
        disk = try cache(server)
        vault.lock()
        await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first)
        var edited = draft
        edited.password = try XCTUnwrap(item.password)
        edited.properties = EntryProperties(item: item)
        let before = edited
        edited.properties?.fields[0].value = "cafe\u{0301}"
        XCTAssertNotEqual(edited, before)
        return edited
    }

    func testOnlineHiddenFieldEditPreservesExactUTF8() async throws {
        let edited = try await hiddenFieldEdit()
        online = true
        let saved = await vault.saveLogin(edited, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(Data(try XCTUnwrap(vault.items.first?.fields.first?.value).utf8), Data("cafe\u{0301}".utf8))
    }

    func testOfflineHiddenFieldEditSurvivesConflictAndPublication() async throws {
        let edited = try await hiddenFieldEdit()
        let saved = await vault.saveProperties(try XCTUnwrap(edited.properties), itemID: itemID, revision: revision)
        XCTAssertNotNil(saved, vault.error ?? "")
        XCTAssertEqual(Data(try XCTUnwrap(vault.pendingItems.first?.item.fields.first?.value).utf8), Data("cafe\u{0301}".utf8))
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true
        await vault.sync()
        XCTAssertEqual(writes, 0)
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        XCTAssertEqual(review.differences, [.fields])
        let resolved = await vault.resolveConflict(review, choices: [.fields: .local])
        XCTAssertTrue(resolved, vault.error ?? "")
        await vault.sync()
        XCTAssertEqual(writes, 1)
        XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(Data(try XCTUnwrap(vault.items.first?.fields.first?.value).utf8), Data("cafe\u{0301}".utf8))
    }

    func testLoginVerificationRejectsCanonicallyEquivalentHiddenFieldBytes() async throws {
        let edited = try await hiddenFieldEdit()
        let prepared = try await LoginDraft.prepare(raw: data(server[0]), draft: edited, client: sdk)
        var response = try XCTUnwrap(JSONSerialization.jsonObject(with: prepared.payload) as? [String: Any])
        response["fields"] = server[0]["fields"]
        let wrong = try JSONDecoder().decode(EncryptedCipher.self, from: data(response))
        let view = try await sdk.vault().ciphers().decrypt(cipher: wrong.sdkValue())
        XCTAssertEqual(view.fields?.first?.value, edited.properties?.fields.first?.value)
        XCTAssertFalse(prepared.verifies(wrong, view: view, draft: edited))
        XCTAssertThrowsError(try EntryProperties.verify(saved: data(response), payload: prepared.payload))
    }

    func testReservedCustomFieldStaysEditableAndCannotBecomeATag() async throws {
        var properties = EntryProperties()
        properties.fields.append(CustomFieldDraft(name: "Label", value: "[]", type: .hidden))
        let id = properties.fields[0].id
        properties.fields[0].name = VaultTags.fieldName
        XCTAssertFalse(properties.fields[0].isTagMarker)
        XCTAssertTrue(properties.fields[0].usesReservedName)
        let issue = try XCTUnwrap(properties.reservedNameIssue)
        XCTAssertTrue(issue.contains(VaultTags.fieldName))
        do {
            _ = try await EntryProperties.payload(raw: data(server[0]), draft: properties, client: sdk)
            XCTFail("A valid JSON value must not let an ordinary field become a marker")
        } catch { XCTAssertEqual(error.localizedDescription, issue) }
        try properties.setTags(["Public"])
        XCTAssertEqual(properties.tags, ["Public"])
        XCTAssertEqual(properties.fields.filter { !$0.isTagMarker }.map(\.id), [id])
        for scheme in [ColorScheme.light, .dark] {
            let view = VStack(spacing: 16) {
                EntryPropertiesSection(vault: vault, draft: .constant(properties), newTag: .constant(""))
            }.padding().environment(\.colorScheme, scheme)
            try await captureMoreTypes(view, name: "Reserved name \(scheme)")
        }
        properties.fields[0].name = "Label"
        XCTAssertNil(properties.reservedNameIssue)
        properties.fields.removeAll { $0.id == id }
        XCTAssertEqual(properties.tags, ["Public"])
    }

    #if os(iOS)
    // Mounting PasswordSaveView starts its own sync. Complete it before
    // changing the fixture's server response or issuing the next retry.
    private func waitForPasswordSaveRefresh() async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while vault.isSyncing && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertFalse(vault.isSyncing)
    }
    #endif

    func testAutoFillPasswordSaveRequiresRetryAfterCompetingSnapshot() async throws {
        vault.lock()
        vault = session(readScope: .autoFill(recordID: nil))
        await vault.unlock(password: TEST_PASSWORD)
        online = true
        let previous = try XCTUnwrap(OfflineProtocol.handler)
        let newer = try cache([])
        OfflineProtocol.handler = { [self] request in
            if request.url?.path == "/api/sync" { disk = newer }
            return try previous(request)
        }
        let outcome = await vault.sync()
        XCTAssertEqual(outcome, .interrupted)
        XCTAssertEqual(disk, newer)
        XCTAssertNil(vault.error)
        XCTAssertNil(vault.syncIssue)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: outcome), .retry(nil))
        #if os(iOS)
        let request = PasswordSaveRequest(service: draft.websites, username: draft.username, password: draft.password)
        for scheme in [ColorScheme.light, .dark] {
            disk = try cache(server)
            let view = PasswordSaveView(vault: vault, request: request, save: { _, _ in XCTFail() }, cancel: {})
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "AutoFill interrupted \(scheme)")
            try await waitForPasswordSaveRefresh()
        }
        #endif
        OfflineProtocol.handler = previous
        let retried = await vault.sync()
        XCTAssertEqual(retried, .adopted)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: retried), .ready)
    }

    func testAutoFillPasswordSaveOffersRetryWhenSyncFails() async throws {
        vault.lock()
        vault = session(readScope: .autoFill(recordID: nil))
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: nil), .waiting)
        let failed = await vault.sync()
        XCTAssertEqual(failed, .failed)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertNil(vault.error)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: failed), .retry(.offline))
        #if os(iOS)
        let request = PasswordSaveRequest(service: draft.websites, username: draft.username, password: draft.password)
        for scheme in [ColorScheme.light, .dark] {
            let view = PasswordSaveView(vault: vault, request: request, save: { _, _ in XCTFail() }, cancel: {})
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "AutoFill offline \(scheme)")
            try await waitForPasswordSaveRefresh()
        }
        #endif
        online = true
        let result = await vault.sync()
        XCTAssertEqual(result, .adopted)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: result), .ready)
        vault.error = "Public error"
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: result), .retry(nil))
        vault.lock()
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: result), .waiting)
    }

    func testPasswordVerificationRejectsCanonicalEquivalentWithDifferentBytes() async throws {
        let request = PasswordSaveRequest(service: draft.websites, username: draft.username, password: "caf\u{00E9}")
        let other = PasswordSaveRequest(service: draft.websites, username: draft.username, password: "cafe\u{0301}")
        let saved = try await PasswordSave.payload(raw: nil, request: request, client: sdk)
        try await PasswordSave.verify(saved: saved, payload: saved, request: request, client: sdk)
        do {
            try await PasswordSave.verify(saved: saved, payload: saved, request: other, client: sdk)
            XCTFail("Accepted different password bytes")
        } catch { XCTAssertEqual(error.localizedDescription, "Saved password verification failed.") }
    }

    func testUncertainPasswordSaveLocksImmediatelyAndOnlineUnlockChecksWithoutReplay() async throws {
        online = true; lostReply = true
        let request = PasswordSaveRequest(service: "https://example.com", username: "public@example.com", password: "public-rotated-password")
        let choice = PasswordSaveChoice(accessRevision: vault.accessRevision, item: try XCTUnwrap(vault.items.first))
        let result = await vault.savePassword(request, choice: choice)
        XCTAssertFalse(result); XCTAssertEqual(writes, 1)
        XCTAssertTrue(recovery.required); XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty)
        XCTAssertTrue(vault.passwordSaveNeedsReview)
        await vault.recheckPasswordSave(request)
        XCTAssertNotNil(vault.error); XCTAssertEqual(writes, 1)
        online = false; await vault.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(recovery.required)
        online = true; lostReply = false; await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? ""); XCTAssertFalse(recovery.required)
        await vault.recheckPasswordSave(request)
        XCTAssertFalse(vault.passwordSaveNeedsReview); XCTAssertNil(vault.error)
        XCTAssertEqual(vault.items.first?.password, request.password); XCTAssertEqual(writes, 1)
    }

    private func corruptWriteResponse(_ change: @escaping (inout [String: Any]) -> Void) throws {
        online = true
        let previous = try XCTUnwrap(OfflineProtocol.handler)
        OfflineProtocol.handler = { [self] request in
            let (status, raw) = try previous(request)
            guard request.url?.path.hasPrefix("/api/ciphers") == true, request.httpMethod != "GET" else { return (status, raw) }
            var response = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            change(&response)
            return (status, try data(response))
        }
    }

    private func assertUnverified(_ saved: Bool, before: EncryptedVault) {
        XCTAssertFalse(saved)
        XCTAssertEqual(writes, 1)
        XCTAssertTrue(recovery.required)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(disk, before)
        XCTAssertTrue(vault.error?.contains("could not verify") == true, vault.error ?? "")
        XCTAssertFalse(vault.error?.localizedCaseInsensitiveContains("saved on the server") == true)
    }

    func testLoginWithoutPropertiesRejectsLostOpaqueServerContent() async throws {
        let before = try XCTUnwrap(disk)
        XCTAssertNil(draft.properties)
        try corruptWriteResponse { $0.removeValue(forKey: "opaqueFutureCiphertext") }
        let saved = await vault.saveLogin(draft, itemID: itemID, revision: revision)
        assertUnverified(saved, before: before)
        XCTAssertNil(try store.load())
    }

    func testSameRevisionDiskReplacementBlocksReviewedSaveBeforeSubmission() async throws {
        online = true
        var other = server
        other[0]["opaqueFutureCiphertext"] = "changed"
        let competing = try cache(other)
        disk = competing
        let saved = await vault.saveLogin(draft, itemID: itemID, revision: revision)
        XCTAssertFalse(saved)
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(disk, competing)
        XCTAssertFalse(recovery.required)
        XCTAssertNil(try store.load())
    }

    func testCompetingCommitAfterSubmissionRequiresRecoveryWithoutOverwritingDisk() async throws {
        online = true
        let competing = try cache([])
        afterWrite = { [weak self] in self?.disk = competing }
        let saved = await vault.saveLogin(draft, itemID: itemID, revision: revision)
        try assertVerifiedCacheFailure(saved ? itemID : nil)
        XCTAssertEqual(disk, competing)
    }

    func testLoginWrongResponseIDDoesNotClaimSuccess() async throws {
        let before = try XCTUnwrap(disk)
        try corruptWriteResponse { $0["id"] = UUID().uuidString }
        let saved = await vault.saveLogin(draft, itemID: itemID, revision: revision)
        assertUnverified(saved, before: before)
    }

    func testLoginUndecryptableResponseDoesNotClaimSuccess() async throws {
        let before = try XCTUnwrap(disk)
        try corruptWriteResponse { $0["key"] = "invalid-ciphertext" }
        let saved = await vault.saveLogin(draft, itemID: itemID, revision: revision)
        assertUnverified(saved, before: before)
    }

    func testOTPAlteredResponseDoesNotClaimSuccess() async throws {
        let before = try XCTUnwrap(disk)
        try corruptWriteResponse { $0["login"] = [:] as [String: Any] }
        let setup = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP")))
        let saved = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(try XCTUnwrap(vault.items.first), in: vault.sessionGeneration))
        assertUnverified(saved, before: before)
    }

    func testSSHAlteredResponseDoesNotClaimSuccess() async throws {
        let before = try XCTUnwrap(disk)
        try corruptWriteResponse { $0["sshKey"] = NSNull() }
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let saved = await vault.saveSSHKey(SSHKeyDraft(name: "Public key", replacement: key), itemID: nil, revision: nil)
        assertUnverified(saved, before: before)
        XCTAssertTrue(vault.sshSaveNeedsReview)
    }

    func testRecordChangedResponseIsUnverified() async throws {
        var draft = try await useRecord(.secureNote)
        draft.notes = "Updated"
        let before = try XCTUnwrap(disk)
        try corruptWriteResponse { $0["id"] = UUID().uuidString }
        let saved = await vault.saveRecord(draft, itemID: itemID, revision: revision)
        assertUnverified(saved != nil, before: before)
    }

    func testPropertiesChangedResponseIsUnverified() async throws {
        let before = try XCTUnwrap(disk)
        var properties = EntryProperties(item: vault.items.first)
        properties.favorite = true
        try corruptWriteResponse { $0["favorite"] = false }
        let saved = await vault.saveProperties(properties, itemID: itemID, revision: revision)
        assertUnverified(saved != nil, before: before)
    }

    func testFolderChangedResponseIsUnverified() async throws {
        let before = try XCTUnwrap(disk)
        online = true
        let original = try XCTUnwrap(OfflineProtocol.handler)
        OfflineProtocol.handler = { [self] request in
            let (status, raw) = try original(request)
            guard request.url?.path == "/api/folders" else { return (status, raw) }
            var response = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            response["name"] = "wrong encrypted name"
            return (status, try data(response))
        }
        let saved = await vault.saveFolder(name: "Public folder", folder: nil)
        assertUnverified(saved != nil, before: before)
    }

    private func assertVerifiedCacheFailure(_ id: String?) throws {
        XCTAssertNil(id)
        XCTAssertEqual(writes, 1)
        XCTAssertTrue(recovery.required)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertNil(try store.load())
        XCTAssertTrue(vault.error?.contains("Saved on the server") == true, vault.error ?? "")
    }

    func testVerifiedRecordReportsCacheFailure() async throws {
        var draft = try await useRecord(.secureNote)
        draft.notes = "Updated"
        online = true; failAfterWrite = true
        let id = await vault.saveRecord(draft, itemID: itemID, revision: revision)
        try assertVerifiedCacheFailure(id)
    }

    func testVerifiedPropertiesReportCacheFailure() async throws {
        var properties = EntryProperties(item: vault.items.first)
        properties.favorite = true
        online = true; failAfterWrite = true
        let id = await vault.saveProperties(properties, itemID: itemID, revision: revision)
        try assertVerifiedCacheFailure(id)
    }

    func testVerifiedFolderReportsCacheFailure() async throws {
        online = true; failAfterWrite = true
        let id = await vault.saveFolder(name: "Public folder", folder: nil)
        try assertVerifiedCacheFailure(id)
    }

    func testVerifiedLoginResponseDistinguishesFailedCacheWrite() async throws {
        online = true
        failAfterWrite = true
        let saved = await vault.saveLogin(draft, itemID: itemID, revision: revision)
        XCTAssertFalse(saved)
        XCTAssertTrue(recovery.required)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertTrue(vault.error?.contains("Saved on the server") == true, vault.error ?? "")
    }

    func testUncertainCodeSaveLocksImmediatelyAndRecoveryDoesNotReplay() async throws {
        online = true; lostReply = true
        let setup = try OTPSetup(url: URL(string: "otpauth://totp/Public?secret=JBSWY3DPEHPK3PXP")!)
        let result = await vault.saveCode(setup, confirmation: OTPSetupConfirmation(try XCTUnwrap(vault.items.first), in: vault.sessionGeneration))
        XCTAssertFalse(result); XCTAssertTrue(recovery.required); XCTAssertFalse(vault.isUnlocked)
        XCTAssertTrue(vault.items.isEmpty); XCTAssertEqual(writes, 1)
        lostReply = false; await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? ""); XCTAssertFalse(recovery.required)
        XCTAssertEqual(vault.items.first?.totp, setup.uri); XCTAssertEqual(writes, 1)
    }

    func testUncertainAttachmentRemovalLocksImmediatelyAndRecoveryDoesNotReplay() async throws {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: data(server[0]))
        let encrypted = try AttachmentUpload.encrypt(bytes: Data("public-file".utf8), name: "public.txt", cipher: cipher.sdkValue(), client: sdk)
        server[0]["attachments"] = [["id": "public-attachment", "fileName": encrypted.attachment.fileName!, "key": encrypted.attachment.key!, "size": String(encrypted.contents.count)]]
        disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        online = true
        let original = try XCTUnwrap(OfflineProtocol.handler)
        OfflineProtocol.handler = { [self] request in
            if request.httpMethod == "DELETE", request.url?.path.contains("/attachment/") == true {
                writes += 1; server[0]["attachments"] = []
                throw URLError(.networkConnectionLost)
            }
            return try original(request)
        }
        let result = await vault.removeAttachment(itemID: itemID, attachmentID: "public-attachment")
        XCTAssertFalse(result); XCTAssertTrue(recovery.required); XCTAssertFalse(vault.isUnlocked)
        XCTAssertTrue(vault.items.isEmpty); XCTAssertEqual(writes, 1)
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? ""); XCTAssertFalse(recovery.required)
        XCTAssertTrue(try XCTUnwrap(vault.items.first).attachments.isEmpty); XCTAssertEqual(writes, 1)
    }

    func testSSHPropertiesSurviveOfflineQueuePublicationAndServerVerification() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        var draft = SSHKeyDraft(name: "Public SSH properties", notes: "Public note", replacement: key)
        var properties = EntryProperties(); properties.favorite = true
        properties.fields = [CustomFieldDraft(name: "Environment", value: "public staging")]
        try properties.setTags(["Work", "Servers"]); draft.properties = properties
        let queued = await vault.saveSSHKey(draft, itemID: nil, revision: nil)
        XCTAssertTrue(queued, vault.error ?? ""); XCTAssertEqual(writes, 0)
        let pending = try XCTUnwrap(vault.pendingItems.first)
        XCTAssertTrue(pending.item.favorite); XCTAssertEqual(pending.item.tags, ["Work", "Servers"])
        online = true; await vault.sync(force: true)
        XCTAssertFalse(vault.hasPendingChanges, vault.pendingIssue ?? ""); XCTAssertEqual(writes, 1)
        let item = try XCTUnwrap(vault.items.first(where: { $0.type == .sshKey }))
        XCTAssertTrue(item.favorite); XCTAssertEqual(item.tags, ["Work", "Servers"])
        XCTAssertEqual(item.fields.first(where: { $0.name == "Environment" })?.value, "public staging")
        XCTAssertEqual(item.sshFingerprint, key.fingerprint)
    }

    func testSSHServerResponseCannotStripProperties() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        var draft = SSHKeyDraft(name: "Public SSH verification", replacement: key)
        var properties = EntryProperties(); properties.favorite = true
        try properties.setTags(["Work"]); draft.properties = properties
        let payload = try await SSHKeyDraft.payload(raw: nil, draft: draft, client: sdk)
        var response = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        for field in ["favorite", "fields"] {
            response = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            response[field] = field == "favorite" ? false : [] as Any
            do {
                _ = try await SSHKeyDraft.verify(saved: data(response), payload: payload, client: sdk)
                XCTFail("Missing SSH properties must fail verification")
            } catch {}
        }
    }

    func testUncertainSSHSaveLocksImmediatelyAndRecoveryDoesNotReplay() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        online = true; lostReply = true
        let result = await vault.saveSSHKey(SSHKeyDraft(name: "Public key", replacement: key), itemID: nil, revision: nil)
        XCTAssertFalse(result); XCTAssertTrue(recovery.required); XCTAssertFalse(vault.isUnlocked)
        XCTAssertTrue(vault.sshKeys.isEmpty); XCTAssertTrue(vault.items.isEmpty); XCTAssertEqual(writes, 1)
        lostReply = false; await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? ""); XCTAssertFalse(recovery.required)
        XCTAssertEqual(vault.items.first(where: { $0.type == .sshKey })?.sshFingerprint, key.fingerprint)
        XCTAssertEqual(writes, 1)
    }

    func testConflictResolutionRefreshesExpiredTokenOnce() async throws {
        let review = try await makeConflict()
        let original = try XCTUnwrap(OfflineProtocol.handler)
        var reads = 0, refreshes = 0
        OfflineProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { refreshes += 1 }
            if request.httpMethod == "GET", request.url?.path.hasPrefix("/api/ciphers/") == true {
                reads += 1
                if reads == 1 { return (401, Data()) }
            }
            return try original(request)
        }
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertTrue(resolved, vault.error ?? ""); XCTAssertEqual(reads, 2); XCTAssertEqual(refreshes, 1)
        XCTAssertEqual(writes, 0)
    }

    func testConflictResolutionRefreshesMissingTokenAfterOfflineRelaunch() async throws {
        let previous = try await makeConflict()
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let stale = await vault.resolveConflict(previous, choices: choices(previous, side: .local))
        XCTAssertFalse(stale)
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        let original = try XCTUnwrap(OfflineProtocol.handler)
        var refreshes = 0
        OfflineProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { refreshes += 1 }
            return try original(request)
        }
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertTrue(resolved, vault.error ?? ""); XCTAssertEqual(refreshes, 1); XCTAssertEqual(writes, 0)
    }

    func testConflictResolutionRepeatedUnauthorizedKeepsEncryptedDraft() async throws {
        let review = try await makeConflict()
        let before = try store.load()?.changes.first?.payload
        let original = try XCTUnwrap(OfflineProtocol.handler)
        var reads = 0, refreshes = 0
        OfflineProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { refreshes += 1 }
            if request.httpMethod == "GET", request.url?.path.hasPrefix("/api/ciphers/") == true {
                reads += 1; return (401, Data())
            }
            return try original(request)
        }
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(resolved); XCTAssertEqual(reads, 2); XCTAssertEqual(refreshes, 1); XCTAssertEqual(writes, 0)
        XCTAssertEqual(try store.load()?.changes.first?.payload, before)
    }

    private func makeConflict() async throws -> VaultConflict {
        try await enqueue()
        var remote = draft; remote.password = "public-server-password"; remote.notes = "Public server note"
        remote.username = "server@example.com"
        let updated = try await LoginDraft.payload(raw: data(server[0]), draft: remote, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: updated) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        return try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
    }
    private func choices(_ review: VaultConflict, side: VaultConflict.Side = .server) -> [VaultConflict.Field: VaultConflict.Side] {
        Dictionary(uniqueKeysWithValues: review.differences.map { ($0, side) })
    }

    func testConflictCombinesChoicesAndPreservesServerMetadataAndPasswordHistory() async throws {
        let review = try await makeConflict()
        XCTAssertEqual(Set(review.differences), [.password, .notes, .username])
        var selected = choices(review); selected[.password] = .local
        let opaque = server[0]["opaqueFutureCiphertext"] as? String
        let resolved = await vault.resolveConflict(review, choices: selected)
        XCTAssertTrue(resolved, vault.error ?? "")
        XCTAssertEqual(writes, 0) // Rebased encrypted queue is durable before publishing.
        XCTAssertEqual(vault.displayItems.first?.password, draft.password)
        XCTAssertEqual(vault.displayItems.first?.notes, "Public server note")
        XCTAssertEqual(vault.displayItems.first?.username, "server@example.com")
        let pending = try XCTUnwrap(store.load()?.changes.first)
        XCTAssertNotNil(pending.reviewedServer)
        let text = String(decoding: try operationBytes(), as: UTF8.self)
        for secret in [draft.password, "public-server-password", "Public server note", draft.username] { XCTAssertFalse(text.contains(secret)) }
        await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first?.password, draft.password)
        XCTAssertEqual(vault.items.first?.notes, "Public server note")
        XCTAssertEqual(server[0]["opaqueFutureCiphertext"] as? String, opaque)
        let saved = try JSONDecoder().decode(EncryptedCipher.self, from: data(server[0]))
        let decrypted = try await sdk.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertEqual(decrypted.passwordHistory?.first?.password, "public-server-password")
    }

    func testConflictKeepingServerRemovesDraftWithoutWriting() async throws {
        let review = try await makeConflict()
        let resolved = await vault.resolveConflict(review, choices: choices(review))
        XCTAssertTrue(resolved); XCTAssertFalse(vault.hasPendingChanges); XCTAssertEqual(writes, 0)
        XCTAssertEqual(vault.displayItems.first?.password, "public-server-password")
    }

    func testConflictRequiresEveryChoiceAndRejectsStalePendingVersion() async throws {
        let review = try await makeConflict()
        let incomplete = await vault.resolveConflict(review, choices: [.password: .local])
        XCTAssertFalse(incomplete); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
        var queue = try XCTUnwrap(store.load()); queue.changes[0].editVersion = UUID(); try seed(queue)
        let stale = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(stale); XCTAssertEqual(writes, 0)
    }

    func testConflictRejectsServerChangesEvenWithinSameRevisionSecond() async throws {
        let review = try await makeConflict()
        server[0]["notes"] = server[0]["name"] // Different valid ciphertext, unchanged revision.
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(resolved); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
        XCTAssertEqual(writes, 0)
    }

    func testRebasedConflictRechecksSnapshotAtPublicationAndSurvivesRelaunch() async throws {
        let review = try await makeConflict()
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertTrue(resolved)
        online = false; vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.displayItems.first?.password, draft.password)
        // A change after review but before PUT must return to review, even within a second.
        server[0]["opaqueFutureCiphertext"] = server[0]["name"]
        online = true; await vault.sync()
        XCTAssertEqual(writes, 0); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
    }

    func testConflictResolutionPreservesDraftWhenOfflineOrRestrictedOrLocked() async throws {
        let review = try await makeConflict()
        online = false
        let offline = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(offline); XCTAssertNotNil(try store.load())
        online = true; server[0]["viewPassword"] = false
        let restricted = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(restricted); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
        vault.lock()
        let locked = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(locked); XCTAssertEqual(writes, 0)
    }

    func testResolvedConflictLostReplyDoesNotRepeatWrite() async throws {
        let review = try await makeConflict()
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertTrue(resolved)
        lostReply = true; await vault.sync()
        XCTAssertFalse(vault.isUnlocked); XCTAssertEqual(writes, 1)
        lostReply = false; await vault.unlock(password: TEST_PASSWORD); await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
    }

    func testConflictSelectedListsPreserveEncryptedRulesAndOpaqueFields() async throws {
        let original = try XCTUnwrap(vault.items.first)
        var properties = EntryProperties(item: original)
        properties.fields = [CustomFieldDraft(name: "Public custom", value: "Local hidden", type: .hidden)]
        properties.favorite = true
        let saved = await vault.saveProperties(properties, itemID: itemID, revision: revision)
        XCTAssertNotNil(saved)
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        var login = try XCTUnwrap(server[0]["login"] as? [String: Any])
        var uris = try XCTUnwrap(login["uris"] as? [[String: Any]])
        uris[0]["match"] = 3 // Exact; preserve the local default when explicitly selected.
        uris[0]["futureSetting"] = "public-metadata"
        login["uris"] = uris; server[0]["login"] = login
        online = true; await vault.sync()
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        XCTAssertEqual(Set(review.differences), [.fields, .favorite, .websites])
        var selected = choices(review, side: .local); selected[.websites] = .server
        let resolved = await vault.resolveConflict(review, choices: selected)
        XCTAssertTrue(resolved, vault.error ?? ""); await vault.sync()
        XCTAssertEqual(vault.items.first?.fields.first?.value, "Local hidden")
        XCTAssertEqual(vault.items.first?.fields.first?.type, .hidden)
        XCTAssertEqual(vault.items.first?.favorite, true)
        let kept = (server[0]["login"] as? [String: Any])?["uris"] as? [[String: Any]]
        XCTAssertEqual(kept?.first?["futureSetting"] as? String, "public-metadata")
        XCTAssertEqual(kept?.first?["match"] as? Int, 3)
    }

    private func databasePayload() async throws -> Data {
        var note = RecordDraft(kind: .secureNote)
        note.name = "Public database"
        note.database = DatabaseConnection(driver: "mysql", host: "db.example.org", port: 3306,
            database: "public", username: "reader", password: "example", tls: "required")
        return try await RecordDraft.payload(raw: nil, draft: note, client: sdk)
    }

    func testOfflineDatabaseRepairIsRejectedBeforeQueueingOrReplacingDraft() async throws {
        let payload = try await databasePayload()
        var raw = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        var fields = try XCTUnwrap(raw["fields"] as? [[String: Any]])
        fields.removeLast() // Missing TLS leaves a plain secure note.
        raw["fields"] = fields
        raw["id"] = itemID
        raw["revisionDate"] = revision
        server = [raw]
        disk = try cache(server)
        vault.lock()
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first)
        XCTAssertNil(item.database)
        var properties = EntryProperties(item: item)
        let tls = CustomFieldDraft(name: "tls", value: "required")
        properties.fields.append(tls)
        XCTAssertNotNil(DatabaseConnection.parse(type: .secureNote, fields: properties.fields.map(\.sdkValue)))
        let saved = await vault.saveProperties(properties, itemID: itemID, revision: revision)
        XCTAssertNil(saved)
        XCTAssertTrue(vault.error?.contains("Database") == true, vault.error ?? "")
        XCTAssertNil(try store.load())
        var note = RecordDraft(kind: .secureNote, item: item)
        note.notes = "Pending note"
        let queued = await vault.saveRecord(note, itemID: itemID, revision: revision)
        XCTAssertNotNil(queued, vault.error ?? "")
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let original = try XCTUnwrap(store.load()?.changes.first)
        note.properties = properties
        let updated = await vault.savePendingRecord(note, pending: pending)
        XCTAssertFalse(updated)
        XCTAssertTrue(vault.error?.contains("Database") == true, vault.error ?? "")
        XCTAssertEqual(try store.load()?.changes.first?.payload, original.payload)
        XCTAssertEqual(vault.pendingItems.first?.snapshot, original.snapshot(in: vault.sessionGeneration))
        XCTAssertEqual(writes, 0)
    }

    func testUnsupportedPendingDraftsDoNotBlockValidDraftOrFolderRecovery() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        try await enqueue(existing: false)
        var queue = try XCTUnwrap(store.load())
        let valid = try XCTUnwrap(queue.changes.first)
        let database = try await databasePayload()
        let invalid = [database, Data("unreadable".utf8)]
        queue.changes = invalid.map { .init(id: UUID(), kind: .create, payload: $0) } + [valid]
        try seed(queue)
        vault.lock()
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertNotNil(vault.pendingIssue)
        XCTAssertEqual(vault.pendingItems.map(\.id), [valid.id])
        XCTAssertTrue(vault.canReviewPending(try XCTUnwrap(vault.pendingItems.first)))
        XCTAssertEqual(vault.pendingFolders.map(\.name), [folder.name])
        online = true
        await vault.sync(force: true)
        XCTAssertEqual(writes, 3) // Create login, trash folder member, delete folder.
        XCTAssertEqual(vault.items.map(\.name), [draft.name])
        XCTAssertTrue(vault.folders.isEmpty)
        XCTAssertTrue(vault.pendingFolders.isEmpty)
        XCTAssertTrue(vault.pendingItems.isEmpty)
        XCTAssertNotNil(vault.pendingIssue)
        XCTAssertEqual(try store.load()?.changes.map(\.payload), invalid)
        XCTAssertEqual(vault.isolatedPending.map(\.reason), [.database, .damaged])
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "Isolated drafts \(name)")
        }
        XCTAssertFalse(recovery.required)
    }

    func testSecureNoteConflictCombinesNameAndNotes() async throws {
        var note = RecordDraft(kind: .secureNote); note.name = "Public note"; note.notes = "Original note"
        let initialNote = try await RecordDraft.payload(raw: nil, draft: note, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: initialNote) as? [String: Any])
        server[0]["id"] = itemID; server[0]["revisionDate"] = revision
        disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        note.notes = "Local note"
        let saved = await vault.saveRecord(note, itemID: itemID, revision: revision)
        XCTAssertNotNil(saved)
        note.name = "Remote title"; note.notes = "Remote note"
        let remoteNote = try await RecordDraft.payload(raw: data(server[0]), draft: note, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: remoteNote) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        let resolved = await vault.resolveConflict(review, choices: [.name: .server, .notes: .local])
        XCTAssertTrue(resolved, vault.error ?? ""); await vault.sync()
        XCTAssertEqual(vault.items.first?.name, "Remote title"); XCTAssertEqual(vault.items.first?.notes, "Local note")
    }

    func testConflictPayloadPreservesPasskeysAttachmentsAndUnselectedCiphertext() async throws {
        let review = try await makeConflict()
        var raw = server[0]
        var login = try XCTUnwrap(raw["login"] as? [String: Any])
        let passkeys: [[String: Any]] = [["credentialId": "public-opaque-credential", "futureField": raw["notes"]!]]
        login["fido2Credentials"] = passkeys; raw["login"] = login
        let attachments: [[String: Any]] = [["id": "public-attachment", "fileName": raw["name"]!, "size": "12", "futureField": raw["notes"]!]]
        raw["attachments"] = attachments
        var selected = choices(review); selected[.password] = .local
        let payload = try await review.payload(local: XCTUnwrap(store.load()?.changes.first?.payload), fresh: data(raw), choices: selected, client: sdk)
        let result = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        let resultLogin = try XCTUnwrap(result["login"] as? [String: Any])
        XCTAssertTrue(NSArray(array: passkeys).isEqual(to: try XCTUnwrap(resultLogin["fido2Credentials"] as? [Any])))
        XCTAssertTrue(NSArray(array: attachments).isEqual(to: try XCTUnwrap(result["attachments"] as? [Any])))
        XCTAssertEqual(result["notes"] as? String, raw["notes"] as? String)
        XCTAssertEqual(resultLogin["username"] as? String, login["username"] as? String)
        XCTAssertEqual(resultLogin["totp"] as? String, login["totp"] as? String)
    }

    func testConflictCannotReplaceChangedItemKeyAndKeepsDraft() async throws {
        let review = try await makeConflict()
        let newPayload = try await LoginDraft.payload(raw: nil, draft: draft, client: sdk)
        let other = try XCTUnwrap(JSONSerialization.jsonObject(with: newPayload) as? [String: Any])
        server[0]["key"] = other["key"]
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(resolved); XCTAssertEqual(writes, 0)
        XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
    }

    func testMatchingConflictValuesFinishWithoutWriteAndRestrictedReviewIsHidden() async throws {
        try await enqueue()
        let updated = try await LoginDraft.payload(raw: data(server[0]), draft: draft, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: updated) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let review = try vault.conflictReview(for: pending)
        XCTAssertTrue(review.differences.isEmpty)
        server[0]["reprompt"] = 1; await vault.sync()
        XCTAssertThrowsError(try vault.conflictReview(for: pending))
        server[0]["reprompt"] = 0; await vault.sync()
        let latest = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        let resolved = await vault.resolveConflict(latest, choices: [:])
        XCTAssertTrue(resolved); XCTAssertFalse(vault.hasPendingChanges); XCTAssertEqual(writes, 0)
    }

    func testConflictReadInterruptedByLockKeepsEncryptedDraft() async throws {
        let review = try await makeConflict()
        lockDuringRead = true
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(resolved); XCTAssertFalse(vault.isUnlocked)
        XCTAssertTrue(vault.pendingItems.isEmpty); XCTAssertEqual(writes, 0)
        XCTAssertEqual(try store.load()?.changes.first?.state, .conflict)
    }

    func testConflictOfflineRelaunchExplainsHowToResumeReview() async throws {
        let previous = try await makeConflict()
        online = false; vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let stale = await vault.resolveConflict(previous, choices: choices(previous, side: .local))
        XCTAssertFalse(stale)
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        let resolved = await vault.resolveConflict(review, choices: choices(review, side: .local))
        XCTAssertFalse(resolved); XCTAssertTrue(vault.error?.contains("refresh the comparison") == true)
        XCTAssertNotNil(try store.load()); XCTAssertEqual(writes, 0)
    }

    private func useRecord(_ kind: RecordKind) async throws -> RecordDraft {
        var record = RecordDraft(kind: kind); record.name = "Public \(kind.title)"; record.notes = "Original public notes"
        for field in record.fields { record.values[field.id] = "original-\(field.id)" }
        try await usePayload(RecordDraft.payload(raw: nil, draft: record, client: sdk))
        return record
    }

    private func usePayload(_ payload: Data) async throws {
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

    func testCardsAndIdentitiesReopenCoalesceAndPublishEncryptedDrafts() async throws {
        for kind in [RecordKind.card, .identity] {
            var record = try await useRecord(kind)
            record.values[record.fields[0].id] = "public-local-value"
            let saved = await vault.saveRecord(record, itemID: itemID, revision: revision)
            XCTAssertNotNil(saved, vault.error ?? "")
            XCTAssertEqual(RecordDraft(kind: kind, item: try XCTUnwrap(vault.displayItems.first)).values, record.values)
            let first = try XCTUnwrap(vault.pendingItems.first)
            record.notes = "public-next-draft"
            let edited = await vault.savePendingRecord(record, pending: first)
            XCTAssertTrue(edited, vault.error ?? ""); XCTAssertEqual(try store.load()?.changes.count, 1)
            let stale = await vault.savePendingRecord(record, pending: first)
            XCTAssertFalse(stale)
            let encrypted = String(decoding: try XCTUnwrap(store.load()?.changes.first?.payload), as: UTF8.self)
            for secret in [record.name, record.notes] + Array(record.values.values) { XCTAssertFalse(encrypted.contains(secret)) }
            vault.lock(); XCTAssertTrue(vault.pendingItems.isEmpty)
            vault = session(); await vault.unlock(password: TEST_PASSWORD)
            XCTAssertEqual(vault.displayItems.first?.notes, record.notes)
            XCTAssertEqual(vault.items.first?.notes, "Original public notes")
            online = true; await vault.sync(); await vault.sync()
            XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
            XCTAssertEqual(RecordDraft(kind: kind, item: try XCTUnwrap(vault.items.first)).values, record.values)
            let container = kind == .card ? "card" : "identity"
            XCTAssertNotNil((server[0][container] as? [String: Any])?["futureEncryptedField"])
        }
    }

    func testCardAndIdentityConflictChoicesCoverEveryFieldIncludingClearing() async throws {
        for kind in [RecordKind.card, .identity] {
            let original = try await useRecord(kind)
            var local = original; var remote = original
            for field in original.fields { local.values[field.id] = "local-\(field.id)"; remote.values[field.id] = "server-\(field.id)" }
            local.values[original.fields[0].id] = ""
            let saved = await vault.saveRecord(local, itemID: itemID, revision: revision)
            XCTAssertNotNil(saved, vault.error ?? "")
            let changed = try await RecordDraft.payload(raw: data(server[0]), draft: remote, client: sdk)
            server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: changed) as? [String: Any])
            server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
            online = true; await vault.sync()
            let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
            let fields: [VaultConflict.Field] = original.fields.map { kind == .card ? .card($0.id) : .identity($0.id) }
            XCTAssertEqual(Set(review.differences), Set(fields))
            var selected = choices(review)
            for (index, field) in fields.enumerated() where index.isMultiple(of: 2) { selected[field] = .local }
            let resolved = await vault.resolveConflict(review, choices: selected)
            XCTAssertTrue(resolved, vault.error ?? "")
            await vault.sync(); XCTAssertEqual(writes, 1)
            let result = RecordDraft(kind: kind, item: try XCTUnwrap(vault.items.first))
            for (index, field) in original.fields.enumerated() {
                XCTAssertEqual(result.values[field.id] ?? "", (index.isMultiple(of: 2) ? local : remote).values[field.id] ?? "")
            }
            let container = kind == .card ? "card" : "identity"
            XCTAssertNotNil((server[0][container] as? [String: Any])?["futureEncryptedField"])
        }
    }

    private func sshSource(_ id: String? = nil) throws -> SSHPrivateKeySource {
        try XCTUnwrap(vault.sshPrivateKeySource(itemID: id ?? itemID))
    }

    private func expectSSHKeyDenied(_ source: SSHPrivateKeySource, id: String? = nil) async {
        do {
            _ = try await vault.sshPrivateKey(itemID: id ?? itemID, source: source)
            XCTFail("Private key disclosure must be denied")
        } catch {}
    }

    func testExistingSSHPrivateKeyIsDecryptedByIDWithoutChangingCacheOrSummary() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Existing public SSH fixture", replacement: key), client: sdk))
        let other = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let otherPayload = try await SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Other key", replacement: other), client: sdk)
        server.append(try XCTUnwrap(JSONSerialization.jsonObject(with: otherPayload) as? [String: Any]))
        disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let before = disk.sync
        let value = try await vault.sshPrivateKey(itemID: itemID, source: sshSource())
        XCTAssertEqual(value, key.privateKey)
        XCTAssertNotEqual(value, other.privateKey)
        XCTAssertEqual(disk.sync, before)
        XCTAssertFalse(String(describing: vault.items).contains(key.privateKey))
        XCTAssertFalse(String(decoding: disk.sync, as: UTF8.self).contains(key.privateKey))
        XCTAssertEqual(writes, 0)
    }

    func testSSHPrivateKeyRejectsSupersededSnapshotAndRecoveryBeforeNextTick() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Public SSH", replacement: key), client: sdk))
        let original = disk
        for pending in [false, true] {
            let source = try sshSource()
            if pending { try recovery.mark() } else { disk = try cache([]) }
            await expectSSHKeyDenied(source)
            XCTAssertNil(vault.sshPrivateKeySource(itemID: itemID))
            XCTAssertFalse(vault.isUnlocked)
            disk = original
            try recovery.clear()
            await vault.unlock(password: TEST_PASSWORD)
        }
    }

    func testSSHPrivateKeyRejectsLockedMissingRestrictedAndStaleCurrentItems() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Public SSH", replacement: key), client: sdk))
        let source = try sshSource()
        await expectSSHKeyDenied(SSHPrivateKeySource(revision: "stale"))
        await expectSSHKeyDenied(source, id: UUID().uuidString)
        let item = try XCTUnwrap(vault.items.first)
        vault.items[0].canViewSecrets = false
        await expectSSHKeyDenied(source)
        vault.items = [item]; vault.items[0].type = .login
        await expectSSHKeyDenied(source)
        vault.items = [item]; vault.items[0].deletedAt = .now
        await expectSSHKeyDenied(source)
        vault.items = []
        await expectSSHKeyDenied(source)
        vault.items = [item]; vault.lock()
        await expectSSHKeyDenied(source)
        XCTAssertNil(vault.sshPrivateKeySource(itemID: itemID))
    }

    func testSSHPrivateKeyChecksEncryptedAccessAndRevisionDespiteStaleSummary() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Public SSH", replacement: key), client: sdk))
        let source = try sshSource()
        let original = server[0]
        for (field, value) in [("type", 1 as Any), ("deletedDate", revision), ("archivedDate", revision),
                               ("viewPassword", false), ("reprompt", 1), ("revisionDate", "changed"),
                               ("organizationId", UUID().uuidString), ("partialData", ["restricted": true])] {
            server[0] = original; server[0][field] = value
            vault.cache = try cache(server)
            await expectSSHKeyDenied(source)
        }
    }

    func testSSHPrivateKeyCannotBeReadThroughAutoFillScope() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Public SSH", replacement: key), client: sdk))
        let item = try XCTUnwrap(vault.items.first)
        let source = try sshSource()
        for scope in [VaultReadScope.autoFill(recordID: nil), .autoFill(recordID: itemID)] {
            vault.lock(); vault = session(readScope: scope); await vault.unlock(password: TEST_PASSWORD)
            vault.items = [item] // A caller's stale metadata cannot widen the session scope.
            XCTAssertNil(vault.sshPrivateKeySource(itemID: itemID))
            await expectSSHKeyDenied(source)
        }
    }

    func testLegacyExistingSSHPrivateKeyExportsWithoutMigration() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        func encrypt(_ value: String) throws -> String {
            try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: value, revisionDate: .now)).name
        }
        let object: [String: Any] = ["id": itemID, "type": 5, "key": NSNull(), "name": try encrypt("Legacy public SSH"),
            "revisionDate": revision, "sshKey": ["privateKey": try encrypt(key.privateKey),
                "publicKey": try encrypt(key.publicKey), "keyFingerprint": try encrypt(key.fingerprint)]]
        try await usePayload(data(object))
        let value = try await vault.sshPrivateKey(itemID: itemID, source: sshSource())
        XCTAssertEqual(value, key.privateKey)
        XCTAssertNil(server[0]["key"] as? String)
        XCTAssertEqual(writes, 0)
    }

    func testProtectedExistingSSHPrivateKeyRequiresAndRevokesMasterPassword() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let payload = try await SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Protected SSH", replacement: key), client: sdk)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        object["reprompt"] = 1
        try await usePayload(data(object))
        XCTAssertNil(vault.sshPrivateKeySource(itemID: itemID))
        let allowed = await vault.authorizeItem(itemID, password: TEST_PASSWORD)
        XCTAssertTrue(allowed)
        let source = try sshSource()
        let value = try await vault.sshPrivateKey(itemID: itemID, source: source)
        XCTAssertEqual(value, key.privateKey)
        vault.revokeItemAccess(itemID)
        await expectSSHKeyDenied(source)
        XCTAssertTrue(vault.sshKeys.isEmpty, "Reprompt export must not enable agent signing")
    }

    func testSSHPrivateKeyUsesQueuedReplacementAndRejectsStaleOrConflictedDraft() async throws {
        let original = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Public SSH", replacement: original), client: sdk))
        let confirmed = try sshSource()
        let replacement = try await vault.prepareSSHKey(algorithm: .ed25519)
        let saved = await vault.saveSSHKey(SSHKeyDraft(name: "Public SSH", replacement: replacement), itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        await expectSSHKeyDenied(confirmed)
        let pending = try sshSource()
        let value = try await vault.sshPrivateKey(itemID: itemID, source: pending)
        XCTAssertEqual(value, replacement.privateKey)
        XCTAssertNotEqual(value, original.privateKey)
        var queue = try XCTUnwrap(store.load())
        queue.changes[0].editVersion = UUID(); try seed(queue)
        await expectSSHKeyDenied(pending)
        await vault.refreshPendingChanges()
        let updated = try sshSource()
        queue.changes[0].state = .conflict; try seed(queue)
        await vault.refreshPendingChanges()
        await expectSSHKeyDenied(updated)
        XCTAssertNil(vault.sshPrivateKeySource(itemID: itemID))
    }

    func testGeneratedSSHCreationCanRevealCopyAndReopenEncryptedPendingKey() async throws {
        let key = try await vault.prepareSSHKey(algorithm: .ed25519)
        var draft = SSHKeyDraft(name: "New public SSH", replacement: key)
        let reveal = SSHPrivateKeyReveal()
        var copied: String?
        await reveal.use(copy: false, authorized: { self.vault.isUnlocked }, loadKey: { try XCTUnwrap(draft.replacement).privateKey }, copyKey: { copied = $0 })
        XCTAssertEqual(reveal.value, key.privateKey)
        reveal.clear()
        await reveal.use(copy: true, authorized: { self.vault.isUnlocked }, loadKey: { try XCTUnwrap(draft.replacement).privateKey }, copyKey: { copied = $0 })
        XCTAssertNil(reveal.value); XCTAssertEqual(copied, key.privateKey)
        let saved = await vault.saveSSHKey(draft, itemID: nil, revision: nil)
        XCTAssertTrue(saved, vault.error ?? "")
        draft.replacement = nil; reveal.clear()
        let id = try XCTUnwrap(vault.pendingItems.first?.item.id)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let reopened = try await vault.sshPrivateKey(itemID: id, source: sshSource(id))
        XCTAssertEqual(reopened, key.privateKey)
        XCTAssertNil(reveal.value)
    }

    func testSSHRevealDropsLateResultsAfterClearOrRevokedAccess() async throws {
        let reveal = SSHPrivateKeyReveal()
        var resume: CheckedContinuation<String, Never>?
        var copies: [String] = []
        let task = Task { await reveal.use(copy: true, authorized: { true }, loadKey: {
            await withCheckedContinuation { resume = $0 }
        }, copyKey: { copies.append($0) }) }
        while resume == nil { await Task.yield() }
        reveal.clear() // Lock, background, source change or dismissal.
        resume?.resume(returning: "public-fixture-key")
        await task.value
        XCTAssertNil(reveal.value); XCTAssertTrue(copies.isEmpty); XCTAssertFalse(reveal.loading)
        var allowed = true
        await reveal.use(copy: false, authorized: { allowed }, loadKey: { allowed = false; return "public-fixture-key" }, copyKey: { copies.append($0) })
        XCTAssertNil(reveal.value)
        // Recheck the live session after the loader returns, even before a view
        // has observed the lock and cleared its presentation state.
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Public SSH", replacement: key), client: sdk))
        let source = try sshSource()
        await reveal.use(copy: true, authorized: { self.vault.sshPrivateKeySource(itemID: self.itemID) == source },
                         loadKey: { self.vault.lock(); return key.privateKey }, copyKey: { copies.append($0) })
        XCTAssertNil(reveal.value); XCTAssertTrue(copies.isEmpty)
    }

    func testNewCardIdentityAndSSHKeyPersistAndPublishOnce() async throws {
        for kind in [RecordKind.card, .identity] {
            var record = RecordDraft(kind: kind); record.name = "New public \(kind.title)"
            record.values[record.fields[0].id] = "Public fixture"
            let saved = await vault.saveRecord(record, itemID: nil, revision: nil)
            XCTAssertNotNil(saved, vault.error ?? "")
        }
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let saved = await vault.saveSSHKey(SSHKeyDraft(name: "New public SSH key", replacement: key), itemID: nil, revision: nil)
        XCTAssertTrue(saved, vault.error ?? ""); XCTAssertEqual(vault.pendingItems.count, 3)
        XCTAssertFalse(vault.sshKeys.contains { $0.name == "New public SSH key" })
        for change in try XCTUnwrap(store.load()).changes {
            XCTAssertFalse(String(decoding: change.payload, as: UTF8.self).contains(key.privateKey))
        }
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.pendingItems.count, 3)
        online = true; await vault.sync(); await vault.sync()
        XCTAssertEqual(writes, 3); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertTrue(vault.sshKeys.contains { $0.name == "New public SSH key" })
    }

    private func makeSSHConflict() async throws -> (VaultConflict, SshKeyView, SshKeyView) {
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

    func testSSHConflictKeepsKeySetTogetherAndUsesConfirmedAgentKeyUntilSync() async throws {
        let (review, local, _) = try await makeSSHConflict()
        XCTAssertEqual(Set(review.differences), [.notes, .sshKey])
        var selected = choices(review); selected[.sshKey] = .local
        let resolved = await vault.resolveConflict(review, choices: selected)
        XCTAssertTrue(resolved, vault.error ?? "")
        let opaque = (server[0]["sshKey"] as? [String: Any])?["futureEncryptedField"] as? String
        let stored = String(decoding: try XCTUnwrap(store.load()?.changes.first?.payload), as: UTF8.self)
        XCTAssertFalse(stored.contains(local.privateKey))
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        await vault.sync(); XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: data(server[0]))
        let view = try await sdk.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        XCTAssertEqual(view.sshKey, local); XCTAssertEqual(view.notes, "Server notes")
        XCTAssertEqual((server[0]["sshKey"] as? [String: Any])?["futureEncryptedField"] as? String, opaque)
    }

    func testSSHConflictCanKeepServerKeyOrSaveLocalKeyAsNew() async throws {
        let (review, _, remote) = try await makeSSHConflict()
        var selected = choices(review); selected[.notes] = .local
        let resolved = await vault.resolveConflict(review, choices: selected)
        XCTAssertTrue(resolved, vault.error ?? ""); await vault.sync()
        XCTAssertEqual(vault.items.first?.sshFingerprint, remote.fingerprint)
        XCTAssertEqual(vault.items.first?.notes, "Second local notes")
        let (next, local, _) = try await makeSSHConflict()
        await vault.keepPendingAsNew(next.pending.snapshot); await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertEqual(vault.items.count, 2)
        XCTAssertEqual(vault.items.first(where: { $0.id != itemID })?.sshFingerprint, local.fingerprint)
        XCTAssertFalse(vault.hasPendingChanges)
    }

    func testMoreTypesLostRepliesNeverRepeatWrites() async throws {
        for type in [3, 4, 5] {
            if let kind = RecordKind(rawValue: UInt8(type)) {
                var record = try await useRecord(kind); record.notes = "Offline change"
                let result = await vault.saveRecord(record, itemID: itemID, revision: revision); XCTAssertNotNil(result)
            } else {
                let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
                try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "SSH", replacement: key), client: sdk))
                let result = await vault.saveSSHKey(SSHKeyDraft(name: "SSH changed"), itemID: itemID, revision: revision); XCTAssertTrue(result)
            }
            online = true; lostReply = true; await vault.sync()
            XCTAssertEqual(writes, 1); XCTAssertEqual(try store.load()?.changes.first?.state, .uncertain)
            lostReply = false; await vault.unlock(password: TEST_PASSWORD); await vault.sync()
            XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges, vault.pendingIssue ?? "")
        }
    }

    func testCardAndIdentityConflictCanKeepAsNewWithoutChangingType() async throws {
        for kind in [RecordKind.card, .identity] {
            var record = try await useRecord(kind); record.notes = "Local copy"
            let result = await vault.saveRecord(record, itemID: itemID, revision: revision); XCTAssertNotNil(result)
            server[0]["revisionDate"] = "2026-10-12T01:00:00Z"; online = true; await vault.sync()
            await vault.keepPendingAsNew(try XCTUnwrap(vault.pendingItems.first).snapshot); await vault.sync()
            XCTAssertEqual(writes, 1); XCTAssertEqual(vault.items.count, 2)
            XCTAssertEqual(vault.items.first(where: { $0.id != itemID })?.type, kind.cipherType)
            XCTAssertEqual(vault.items.first(where: { $0.id != itemID })?.notes, record.notes)
        }
    }

    func testMoreTypesRejectRestrictedOfflinePayloadsAndChangedServerType() async throws {
        for kind in [RecordKind.card, .identity] {
            let record = try await useRecord(kind)
            for (key, value) in [("edit", false as Any), ("viewPassword", false as Any), ("reprompt", 1 as Any),
                                  ("key", NSNull()), ("organizationId", UUID().uuidString as Any), ("partialData", [:] as Any)] {
                var restricted = server[0]; restricted[key] = value
                XCTAssertThrowsError(try VaultPendingChanges.validatePayload(data(restricted)))
            }
            let result = await vault.saveRecord(record, itemID: itemID, revision: revision); XCTAssertNotNil(result)
            server[0]["type"] = 2; server[0]["secureNote"] = ["type": 0]
            online = true; await vault.sync()
            XCTAssertEqual(writes, 0); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
            await vault.discardPendingChange(try XCTUnwrap(vault.pendingItems.first).snapshot)
        }
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "SSH", replacement: key), client: sdk))
        for field in ["edit", "viewPassword"] {
            var restricted = server[0]; restricted[field] = false
            do {
                _ = try await SSHKeyDraft.payload(raw: data(restricted), draft: SSHKeyDraft(name: "Changed"), client: sdk)
                XCTFail("Restricted SSH key was editable")
            } catch {}
        }
        server[0]["reprompt"] = 1; disk = try cache(server)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let result = await vault.saveSSHKey(SSHKeyDraft(name: "Blocked"), itemID: itemID, revision: revision)
        XCTAssertFalse(result); XCTAssertNil(try store.load()); XCTAssertEqual(writes, 0)
    }

    func testMoreTypesPublicLayouts() async throws {
        for kind in [RecordKind.card, .identity] {
            var local = try await useRecord(kind)
            let field = kind == .card ? "number" : "passportNumber"
            local.values[field] = "Local public fixture"
            let result = await vault.saveRecord(local, itemID: itemID, revision: revision); XCTAssertNotNil(result)
            try await captureMoreTypes(RecordEditor(vault: vault, kind: kind, item: vault.displayItems.first), name: "\(kind.title) pending editor")
            server[0]["revisionDate"] = "2026-10-12T01:00:00Z"; online = true; await vault.sync()
            let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
            try await captureMoreTypes(ConflictReviewView(vault: vault, review: review), name: "\(kind.title) conflict masked")
            await vault.discardPendingChange(review.pending.snapshot)
        }
        let (review, _, _) = try await makeSSHConflict()
        try await captureMoreTypes(ConflictReviewView(vault: vault, review: review), name: "SSH conflict fingerprint")
        await vault.discardPendingChange(review.pending.snapshot)
        try await captureMoreTypes(SSHKeyEditor(vault: vault, item: vault.items.first), name: "SSH editor")
    }

    #if os(iOS)
    private final class SnapshotHost<Content: View>: UIHostingController<Content> {
        private(set) var hasAppeared = false

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            hasAppeared = true
        }
    }
    #endif

    private func captureMoreTypes<V: View>(_ content: V, name: String) async throws {
        let view = content.environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: AnyView(view))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 720), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.makeKeyAndOrderFront(nil)
        try await Task.sleep(for: .milliseconds(200)); host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        // Ordering out a Mac window can leave its editor mounted. Dismiss
        // the fixture before the next step attempts to publish its draft.
        host.rootView = AnyView(EmptyView())
        host.view.layoutSubtreeIfNeeded()
        window.orderOut(nil)
        #else
        let host = SnapshotHost(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = host
        window.makeKeyAndVisible()
        let updates = UIUpdateLink(view: host.view)
        defer {
            updates.isEnabled = false
            window.isHidden = true
            window.rootViewController = nil
        }
        host.view.frame = window.bounds
        window.layoutIfNeeded()
        // The first commit can precede viewDidAppear. Tearing down the window
        // then interrupts UIKit's appearance transition and can miss the expanded draft.
        let frame = XCTestExpectation(description: "Layout for \(name)")
        updates.addAction(to: .afterCATransactionCommit) { [weak host] link, _ in
            guard host?.hasAppeared == true else { return }
            link.isEnabled = false
            frame.fulfill()
        }
        updates.requiresContinuousUpdates = true
        updates.isEnabled = true
        guard await XCTWaiter.fulfillment(of: [frame], timeout: 10) == .completed else {
            return XCTFail("No frame committed after appearance for \(name)")
        }
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            XCTAssertTrue(window.drawHierarchy(in: window.bounds, afterScreenUpdates: false), name)
        }
        let attachment = XCTAttachment(image: image)
        #endif
        attachment.name = name; attachment.lifetime = .keepAlways; add(attachment)
    }

    func testUnknownWebsitePoliciesStayDistinctInConflictReview() async throws {
        func version(_ policy: Int) throws -> [String: Any] {
            var object = server[0]
            var login = try XCTUnwrap(object["login"] as? [String: Any])
            var records = try XCTUnwrap(login["uris"] as? [[String: Any]])
            records[0]["match"] = policy
            login["uris"] = records
            object["login"] = login
            return object
        }
        let local = try version(98)
        server[0] = try version(99)
        disk = try cache(server)
        var queue = try VaultPendingChanges(vault: disk)
        queue.changes = [.init(id: UUID(), kind: .update(itemID: itemID, revision: revision), payload: try data(local), state: .conflict)]
        try seed(queue)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        XCTAssertEqual(review.differences, [.websites])
        let left = VaultConflict.Websites(review.pending.item), right = VaultConflict.Websites(review.server)
        XCTAssertFalse(left.incomplete); XCTAssertFalse(right.incomplete)
        XCTAssertEqual(left.rows.first?.address, right.rows.first?.address)
        XCTAssertEqual(left.rows.first?.label, "Unknown (98)\nNo AutoFill")
        XCTAssertEqual(right.rows.first?.label, "Unknown (99)\nNo AutoFill")
        XCTAssertFalse(VaultConflict.Field.websites.differs(review.server, review.server))
        for scheme in [ColorScheme.light, .dark] {
            try await captureMoreTypes(ConflictReviewView(vault: vault, review: review).environment(\.colorScheme, scheme),
                                       name: "Website conflict \(scheme)")
        }
    }

    func testIncompleteWebsiteComparisonDoesNotGuessPolicyIndexes() async throws {
        let records = try await installMixedWebsites()
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        var item = try XCTUnwrap(vault.items.first)
        let comparison = VaultConflict.Websites(item)
        XCTAssertTrue(comparison.incomplete)
        XCTAssertLessThan(comparison.rows.count, records.count)
        XCTAssertTrue(VaultConflict.Field.websites.differs(item, item))
        item.rawURIMatches.insert(98, at: 0)
        let shifted = VaultConflict.Websites(item)
        XCTAssertTrue(shifted.incomplete)
        XCTAssertEqual(shifted.unpairedPolicies, item.rawURIMatches)
        XCTAssertTrue(shifted.rows.allSatisfy { $0.policy == nil })
    }

    func testConflictComparisonPublicLayout() async throws {
        let review = try await makeConflict()
        let view = ConflictReviewView(vault: vault, review: review).environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 720), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.setContentSize(NSSize(width: 720, height: 720)); window.makeKeyAndOrderFront(nil)
        try await Task.sleep(for: .milliseconds(200)); host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds; try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Conflict comparison public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }

    func testOpenDetailShowsLocalFieldAndReviewAction() async throws {
        let original = try XCTUnwrap(vault.items.first)
        #if os(macOS)
        let view = MacContentView(vault: vault, selection: original.id).environment(\.scenePhase, .active).unredacted().frame(width: 1100, height: 850)
        let host = NSHostingController(rootView: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1100, height: 850), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.setContentSize(NSSize(width: 1100, height: 850)); window.makeKeyAndOrderFront(nil)
        #else
        let view = ContentView(vault: vault, selection: original.id).environment(\.scenePhase, .active).unredacted()
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds
        #endif
        try await Task.sleep(for: .milliseconds(100))
        var changed = draft; changed.notes = "Public offline change visible immediately"
        var properties = EntryProperties(item: original)
        properties.fields.append(CustomFieldDraft(name: "Public new field", value: "Visible local value"))
        changed.properties = properties
        let saved = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        try await Task.sleep(for: .milliseconds(200))
        #if os(macOS)
        host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Open detail local field public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }

    func testPendingLayoutWithPublicFixture() async throws {
        try await enqueue(); server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        let view = PendingChangesView(vault: vault).environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 620), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.makeKeyAndOrderFront(nil)
        try await Task.sleep(for: .milliseconds(150)); host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds; try await Task.sleep(for: .milliseconds(150)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Pending changes public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }

    /// Write untrusted wire fixtures directly. Only the app uses the production admission path.
    private func seed(_ queue: VaultPendingChanges) throws {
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

    private func operationBytes() throws -> Data {
        try FileManager.default.contentsOfDirectory(at: store.ops, includingPropertiesForKeys: nil)
            .sorted { $0.path < $1.path }.reduce(into: Data()) { $0.append(try Data(contentsOf: $1)) }
    }

    private func legacyFile(_ drafts: [Any], jobs: [Any] = [], version: Int = 2) throws {
        try store.clearIfEmpty()
        try data(["version": version, "accountID": serverAccountID, "server": disk.server, "encryptedKey": disk.encryptedKey,
                  "changes": drafts, "folderDeletions": jobs]).write(to: pendingURL)
    }

    private func oldDraft(_ payload: Data, id: UUID = UUID()) -> [String: Any] {
        ["id": id.uuidString, "editVersion": UUID().uuidString, "state": "queued", "payload": payload.base64EncodedString()]
    }

    // The 9acb666 editors always composed properties, even if untouched.
    // Keep that exact two-step encryption instead of injecting a timestamp.
    private func olderEditorPayload(_ type: UInt8, edited: Bool) async throws -> Data {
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

    private func checkUpgrade(_ type: UInt8) async throws {
        for edited in [false, true] {
            online = false
            let payload = try await olderEditorPayload(type, edited: edited)
            let original = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            XCTAssertEqual(try XCTUnwrap(original["lastKnownRevisionDate"] as? String), original["revisionDate"] as? String)
            try legacyFile([oldDraft(payload)], version: 1)
            let before = writes
            vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
            online = true; await vault.sync(force: true)
            XCTAssertEqual(writes, before)
            XCTAssertTrue(vault.pendingItems.isEmpty)
            XCTAssertTrue(try XCTUnwrap(store.load()).changes.isEmpty)
            XCTAssertEqual(vault.isolatedPending.map(\.reason), [.legacy])
            let issue = try XCTUnwrap(vault.isolatedPending.first)
            let opened = await vault.reviewLegacy(issue)
            let review = try XCTUnwrap(opened, vault.error ?? "")
            XCTAssertEqual(review.item.favorite, edited)
            XCTAssertTrue(vault.canRevealLegacy(review))
            if edited {
                XCTAssertEqual(review.item.tags, ["Public"])
                XCTAssertEqual(review.item.fields[0].value, "private field")
            }
            if type == 1 && !edited {
                for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
                    try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                               name: "R20 legacy \(name)")
                    try await captureMoreTypes(PendingChangesView(vault: vault, legacy: review).environment(\.colorScheme, scheme),
                                               name: "R20 review \(name)")
                }
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: pendingURL.path))
            XCTAssertEqual(try store.load()?.reviews.first?.payload, payload)
            let saved = await vault.saveLegacyAsNew(review)
            XCTAssertTrue(saved, vault.error ?? "")
            XCTAssertFalse(vault.canRevealLegacy(review))
            let copy = try XCTUnwrap(store.load()?.changes.first)
            try copy.validateMetadata()
            XCTAssertNil(copy.itemID); XCTAssertNil(copy.revision)
            XCTAssertEqual(copy.state, .queued)
            let result = try XCTUnwrap(JSONSerialization.jsonObject(with: copy.payload) as? [String: Any])
            XCTAssertNil(result["lastKnownRevisionDate"])
            XCTAssertNotEqual(result["id"] as? String, original["id"] as? String)
            for key in ["key", "login", "secureNote", "card", "identity", "sshKey", "fields", "passwordHistory",
                        "favorite", "futureEncryptedField"] where original[key] != nil {
                XCTAssertEqual(result[key] as? NSObject, original[key] as? NSObject, key)
            }
            XCTAssertTrue(vault.isolatedPending.isEmpty)
            XCTAssertEqual(writes, before)
            await vault.sync(force: true); await vault.sync(force: true)
            XCTAssertEqual(writes, before + 1)
            XCTAssertNil(try store.load())
        }
    }

    func testR20LegacyLogin() async throws { try await checkUpgrade(1) }
    func testR20LegacyNote() async throws { try await checkUpgrade(2) }
    func testR20LegacyCard() async throws { try await checkUpgrade(3) }
    func testR20LegacyIdentity() async throws { try await checkUpgrade(4) }
    func testR20LegacySSHKey() async throws { try await checkUpgrade(5) }

    func testR20LegacyRequiresLeaseCapacityAndExactReviewedBytes() async throws {
        let payload = try await olderEditorPayload(1, edited: true)
        let id = UUID()
        try legacyFile([oldDraft(payload, id: id)])
        vault.lock(); vault = session(limit: 1); await vault.unlock(password: TEST_PASSWORD)
        let path = try store.url(id)
        let bytes = try Data(contentsOf: path)
        let first = await vault.reviewLegacy(try XCTUnwrap(vault.isolatedPending.first))
        let limited = try XCTUnwrap(first)
        let fits = await vault.saveLegacyAsNew(limited)
        XCTAssertFalse(fits)
        XCTAssertEqual(try Data(contentsOf: path), bytes)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let record = try XCTUnwrap(vault.isolatedPending.first)
        let opened = await vault.reviewLegacy(record)
        let review = try XCTUnwrap(opened)
        let lease = try recovery.acquire()
        let locked = await vault.saveLegacyAsNew(review)
        lease.release()
        XCTAssertFalse(locked)
        var changed = try Data(contentsOf: path)
        changed.append(32)
        try changed.write(to: path)
        let stale = await vault.saveLegacyAsNew(review)
        XCTAssertFalse(stale)
        await vault.discardIsolated(record)
        XCTAssertEqual(try Data(contentsOf: path), changed)
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertNil(try store.load()); XCTAssertEqual(writes, 0)
    }

    func testR20UnreadableLegacyAndUpdateMissingIDCannotConvert() async throws {
        let payload = try await olderEditorPayload(1, edited: false)
        var damaged = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        damaged["key"] = "broken"
        var incomplete = damaged
        incomplete.removeValue(forKey: "login")
        var missingID = oldDraft(payload)
        missingID["revision"] = revision
        try legacyFile([missingID, oldDraft(data(damaged)), oldDraft(data(incomplete))])
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(vault.isolatedPending.count, 3)
        for record in vault.isolatedPending {
            XCTAssertNotEqual(record.reason, .legacy)
            let review = await vault.reviewLegacy(record)
            XCTAssertNil(review)
        }
        XCTAssertEqual(writes, 0); XCTAssertTrue(vault.pendingItems.isEmpty)
    }

    func testR20DiscardingOneDuplicateNeverReactivatesTheOther() async throws {
        try await enqueue(existing: false)
        let change = try XCTUnwrap(store.load()?.changes.first)
        await vault.discardPendingChange(try XCTUnwrap(vault.pendingItems.first).snapshot)
        let raw = oldDraft(change.payload, id: change.id)
        try legacyFile([raw, raw])
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.isolatedPending.count, 2)
        let retained = try XCTUnwrap(vault.isolatedPending.first)
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.last))
        XCTAssertEqual(try store.load()?.isolated, [retained])
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(vault.isolatedPending, [retained])
        XCTAssertTrue(vault.pendingItems.isEmpty); XCTAssertEqual(writes, 0)
        await vault.discardIsolated(retained)
        XCTAssertNil(try store.load())
    }

    private func addEmptyFolder() async throws -> VaultFolder {
        let id = UUID().uuidString
        let cipher = try sdk.vault().folders().encrypt(folder: FolderView(id: id, name: "Other", revisionDate: .now))
        serverFolders.append(["id": id, "name": cipher.name])
        disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        return try XCTUnwrap(vault.folders.first { $0.id == id })
    }

    func testR20VersionUpgradeNeverReactivatesQuarantinedFolder() async throws {
        let folder = try await folderFixture(two: false)
        let other = try await addEmptyFolder()
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        let job = try XCTUnwrap(vault.pendingFolders.first?.job)
        await vault.stopFolderDeletion(job)
        try legacyFile([], jobs: [["id": job.id.uuidString, "folderID": job.folderID]], version: 1)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let retained = try XCTUnwrap(vault.isolatedPending.first)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(other), destination: .trash)
        let upgraded = try XCTUnwrap(store.load())
        XCTAssertEqual(upgraded.folderDeletions.map(\.folderID), [other.id])
        XCTAssertEqual(upgraded.isolated, [retained])
        online = true; await vault.sync(force: true); await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.folders.map(\.id), [folder.id])
        XCTAssertEqual(vault.isolatedPending, [retained])
        XCTAssertTrue(try FileManager.default.fileExists(atPath: store.ops.appendingPathComponent(retained.filename).path))
        await vault.discardIsolated(retained)
        XCTAssertNil(try store.load())
    }

    private func renamedDuringRecovery(lost: Bool) async throws {
        let folder = try await folderFixture()
        online = true
        if lost { afterWrite = { [unowned self] in lostReply = writes == 2 } }
        else { failWriteNumber = 2 }
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        XCTAssertTrue(recovery.required); XCTAssertEqual(writes, 2)
        serverFolders[0]["name"] = try sdk.vault().folders().encrypt(folder: FolderView(id: folder.id, name: "Renamed", revisionDate: .now)).name
        failWriteNumber = nil; afterWrite = nil; lostReply = false
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        await vault.sync(force: true); await vault.sync(force: true)
        let job = try XCTUnwrap(store.load()?.folderDeletions.first)
        try job.validateMetadata()
        XCTAssertEqual(job.state, lost ? .conflict : .queued)
        XCTAssertEqual(job.effectiveState, lost ? .conflict : .uncertain)
        XCTAssertEqual(job.completed, lost ? 2 : 1)
        XCTAssertEqual(vault.pendingFolders.map(\.job), [job])
        XCTAssertTrue(vault.isolatedPending.isEmpty)
        XCTAssertFalse(recovery.required); XCTAssertEqual(writes, 2)
        if !lost {
            var invalid = job
            XCTAssertThrowsError(try invalid.transition(to: .conflict))
            XCTAssertEqual(try store.load()?.folderDeletions, [job])
        }
        await vault.stopFolderDeletion(job)
        XCTAssertNil(try store.load())
    }

    func testR20RenameAndUnresolvedMemberKeepUncertainty() async throws {
        try await renamedDuringRecovery(lost: false)
    }

    func testR20RenameAfterLostMemberReplyKeepsConfirmedProgress() async throws {
        try await renamedDuringRecovery(lost: true)
    }

    func testR20ChangedReceiptDoesNotAbortIndependentJob() async throws {
        let first = try await folderFixture()
        let other = try await addEmptyFolder()
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(first), destination: .noFolder)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(other), destination: .trash)
        let job = try XCTUnwrap(store.load()?.folderDeletions.first)
        let confirmedID = job.members[0].id
        afterWrite = { [unowned self] in
            if writes == 2, let index = server.firstIndex(where: { $0["id"] as? String == confirmedID }) {
                server[index]["revisionDate"] = "2026-10-15T00:00:00Z"
            }
        }
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 3)
        XCTAssertEqual(vault.folders.map(\.id), [first.id])
        XCTAssertTrue(vault.isUnlocked); XCTAssertFalse(recovery.required)
        XCTAssertEqual(vault.isolatedPending.map(\.id), [job.id])
        XCTAssertEqual(try store.load()?.folderDeletions.map(\.state), [.conflict])
        await vault.sync(force: true)
        XCTAssertEqual(writes, 3)
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertNil(try store.load())
    }

    func testMetadataEditPreservesAnIntentionallySharedSSHFingerprint() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let original = SSHKeyDraft(name: "Public SSH", replacement: key)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: original, client: sdk))
        var duplicate = server[0]
        duplicate["id"] = UUID().uuidString
        server.append(duplicate)
        vault.lock()
        disk = try cache(server)
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.items.filter { $0.sshFingerprint == key.fingerprint }.count, 2)
        let saved = await vault.saveSSHKey(SSHKeyDraft(name: "Renamed", replacement: key),
                                           itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let edited = await vault.savePendingSSHKey(SSHKeyDraft(name: "Metadata only", replacement: key), pending: pending)
        XCTAssertTrue(edited, vault.error ?? "")
        online = true
        await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.items.first { $0.id == itemID }?.name, "Metadata only")
        XCTAssertEqual(vault.items.filter { $0.sshFingerprint == key.fingerprint }.count, 2)
        XCTAssertNil(try store.load())
    }

    func testR20DuplicatePendingSSHReplacementAndOwnSource() async throws {
        let original = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let draft = SSHKeyDraft(name: "Public SSH", replacement: original)
        try await usePayload(SSHKeyDraft.payload(raw: nil, draft: draft, client: sdk))
        let duplicate = await vault.saveSSHKey(draft, itemID: nil, revision: nil)
        XCTAssertFalse(duplicate)
        let other = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let saved = await vault.saveSSHKey(SSHKeyDraft(name: "Other", replacement: other), itemID: nil, revision: nil)
        XCTAssertTrue(saved)
        let pending = try XCTUnwrap(vault.pendingItems.first)
        let originalBytes = try operationBytes()
        let refused = await vault.savePendingSSHKey(draft, pending: pending)
        XCTAssertFalse(refused)
        XCTAssertTrue(vault.error?.contains("already saved") == true)
        XCTAssertEqual(try operationBytes(), originalBytes)
        await vault.discardPendingChange(pending.snapshot)
        let own = await vault.saveSSHKey(draft, itemID: itemID, revision: revision)
        XCTAssertTrue(own)
        let edited = await vault.savePendingSSHKey(SSHKeyDraft(name: "Renamed", replacement: original),
                                                  pending: try XCTUnwrap(vault.pendingItems.first))
        XCTAssertTrue(edited, vault.error ?? "")
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.items.first?.name, "Renamed")
        XCTAssertNil(try store.load())
    }

    func testR20NewlySyncedSSHDuplicateBlocksOnlyThatPublication() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let draft = SSHKeyDraft(name: "Local key", replacement: key)
        let queued = await vault.saveSSHKey(draft, itemID: nil, revision: nil)
        XCTAssertTrue(queued)
        let neighbor = await vault.saveLogin(self.draft, itemID: nil, revision: nil)
        XCTAssertTrue(neighbor)
        let synced = try await SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Other device", replacement: key), client: sdk)
        server.append(try XCTUnwrap(JSONSerialization.jsonObject(with: synced) as? [String: Any]))
        online = true; await vault.sync(force: true); await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.items.filter { $0.sshFingerprint == key.fingerprint }.count, 1)
        XCTAssertEqual(try store.load()?.changes.map(\.state), [.conflict])
        XCTAssertEqual(vault.pendingItems.first?.item.sshFingerprint, key.fingerprint)
        let retry = await vault.keepPendingAsNew(try XCTUnwrap(vault.pendingItems.first).snapshot)
        XCTAssertFalse(retry)
        XCTAssertEqual(try store.load()?.changes.map(\.state), [.conflict])
        XCTAssertFalse(recovery.required)
    }

    func testR20CollapsedPendingRowsDoNotReadTheFile() async throws {
        try await enqueue()
        var queue = try XCTUnwrap(store.load())
        let source = queue.changes[0]
        for _ in 0..<12 {
            queue.changes.append(.init(id: UUID(), kind: .create, payload:
                try await LoginDraft.payload(raw: nil, draft: draft, client: sdk)))
        }
        try seed(queue)
        var loads = 0
        vault.lock()
        vault = session(readPending: { url in loads += 1; return try Data(contentsOf: url) })
        await vault.unlock(password: TEST_PASSWORD)
        let pending = try XCTUnwrap(vault.pendingItems.first)
        XCTAssertEqual(pending.id, source.id)
        loads = 0
        for item in vault.pendingItems { XCTAssertTrue(vault.canDisplayPending(item)) }
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "R20 collapsed \(name)")
        }
        XCTAssertEqual(loads, 0)
        queue.changes[0].editVersion = UUID()
        try seed(queue)
        XCTAssertFalse(vault.canReviewPending(pending))
        XCTAssertGreaterThan(loads, 0)
    }

    func testMigrationCanResumeAfterDirectoryCommitAndKeepsReviewedQuarantine() async throws {
        let update = try await LoginDraft.payload(raw: data(server[0]), draft: draft, client: sdk)
        var record = oldDraft(update)
        record["itemID"] = itemID
        record["revision"] = revision
        let legacy = oldDraft(try await olderEditorPayload(1, edited: false))
        let encoded = try JSONSerialization.data(withJSONObject: legacy, options: [.sortedKeys, .withoutEscapingSlashes])
        let header = ["cause": "legacy", "kind": "Draft", "sha256": Data(SHA256.hash(data: encoded)).base64EncodedString()]
        let file = try data(["version": 1, "server": disk.server, "accountID": serverAccountID, "encryptedKey": disk.encryptedKey,
                             "changes": [record], "quarantined": [[header, legacy], [header, ["broken": true]]]])
        let path = directory.appendingPathComponent("pending.json")
        try file.write(to: path)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(FileManager.default.fileExists(atPath: path.path))
        XCTAssertEqual(vault.pendingItems.first?.existingID, itemID)
        XCTAssertEqual(Set(vault.isolatedPending.map(\.reason)), [.legacy, .malformed])
        let bytes = try operationBytes()
        try file.write(to: path)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(FileManager.default.fileExists(atPath: path.path))
        XCTAssertEqual(try operationBytes(), bytes)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(server.count, 1)
        XCTAssertEqual(vault.isolatedPending.count, 2)
    }

    func testUnreadableFileDoesNotBlockValidSibling() async throws {
        try await enqueue()
        let bad = try store.ops.appendingPathComponent("denied.json")
        try Data("damaged".utf8).write(to: bad)
        vault.lock()
        vault = session(readPending: { url in
            if url.lastPathComponent == bad.lastPathComponent { throw CocoaError(.fileReadNoPermission) }
            return try Data(contentsOf: url)
        })
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.pendingItems.count, 1)
        XCTAssertEqual(vault.isolatedPending.first?.filename, bad.lastPathComponent)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        let stale = try XCTUnwrap(vault.isolatedPending.first)
        try Data("replacement".utf8).write(to: bad, options: .atomic)
        await vault.discardIsolated(stale)
        XCTAssertEqual(try Data(contentsOf: bad), Data("replacement".utf8))
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertNil(try store.load())
    }

    func testInvalidLegacyUpdatesCannotBecomeCreatesOrBlockValidNeighbors() async throws {
        let payload = try await LoginDraft.payload(raw: data(server[0]), draft: draft, client: sdk)
        let create = try await LoginDraft.payload(raw: nil, draft: draft, client: sdk)
        let invalid: [[String: Any]] = [
            ["revision": revision], ["itemID": itemID], ["itemID": itemID, "revision": ""],
            ["itemID": UUID().uuidString, "revision": revision], ["itemID": itemID, "revision": "2026-10-13T00:00:00Z"],
            ["server": "wrong"], ["editVersion": UUID.zero.uuidString]
        ]
        let records = invalid.map { oldDraft(payload).merging($0) { _, value in value } }
        try legacyFile(records + [oldDraft(create)])
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.isolatedPending.count, invalid.count)
        XCTAssertEqual(vault.pendingItems.count, 1)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertTrue(vault.hasPendingChanges)
        XCTAssertFalse(vault.hasPublishablePendingChanges)
        XCTAssertEqual(vault.isolatedPending.count, invalid.count)
    }

    func testDraftComparisonAndPayloadMustDescribeOneOperation() async throws {
        try await enqueue()
        var queue = try XCTUnwrap(store.load())
        var wrong = server[0]
        wrong["id"] = UUID().uuidString
        queue.changes[0] = .init(id: queue.changes[0].id,
            kind: .update(itemID: itemID, revision: revision, reviewedServer: try data(wrong)), payload: queue.changes[0].payload)
        try seed(queue)
        await vault.refreshPendingChanges()
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(vault.isolatedPending.count, 1)
    }

    func testWrongDestinationAndMemberIdentityNeverAuthorizeWrites() async throws {
        let folder = try await folderFixture()
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        let queue = try XCTUnwrap(store.load())
        var job = try XCTUnwrap(queue.folderDeletions.first)
        let active = job.members[0]
        let source = try XCTUnwrap(active.state.ciphers.first)
        for state in [PendingFolderDeletion.FolderMemberState.pendingTrash(source: source),
                      .alreadyTrashed(source: source), job.members[1].state, .pendingMove(source: source, destination: source)] {
            job = corruptMember(job, state)
            try store.put(.deleteFolder(job), in: queue)
            await vault.refreshPendingChanges()
            online = true; await vault.sync(force: true)
            XCTAssertEqual(vault.isolatedPending.map(\.id), [job.id])
            XCTAssertEqual(writes, 0)
        }
    }

    func testCompactCompletionCannotSkipAnActiveMember() async throws {
        let folder = try await folderFixture(two: false)
        for destination in FolderEntryDestination.allCases {
            _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: destination)
            var queue = try XCTUnwrap(store.load())
            var job = try XCTUnwrap(queue.folderDeletions.first)
            job = corruptMember(job, .confirmed(try .init(data(server[0]))))
            queue.folderDeletions = [job]
            try seed(queue)
            let original = try operationBytes()
            await vault.refreshPendingChanges()
            online = true
            await vault.sync(force: true)
            XCTAssertEqual(writes, 0)
            XCTAssertEqual(try operationBytes(), original)
            XCTAssertEqual(vault.isolatedPending.map(\.id), [job.id])
            await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
            XCTAssertNil(try store.load())
            online = false
        }
    }

    func testLegacyEmptyFolderRechecksMembershipImmediatelyBeforeDeletion() async throws {
        let changed = try await addEmptyFolder()
        let empty = try await addEmptyFolder()
        try legacyFile([], jobs: [changed, empty].map { folder -> [String: Any] in
            ["id": UUID().uuidString, "folderID": folder.id, "encryptedName": folder.encryptedName,
             "destination": "No folder", "members": [], "state": "queued"]
        })
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isolatedPending.isEmpty)
        XCTAssertEqual(try store.load()?.folderDeletions.map(\.folderID), [changed.id, empty.id])

        let respond = try XCTUnwrap(OfflineProtocol.handler)
        var reads = 0
        OfflineProtocol.handler = { [self] request in
            if request.url?.path == "/api/sync" {
                reads += 1
                // Leave both the initial sync and the publisher's first read empty.
                if reads == 3 { server[0]["folderId"] = changed.id }
            }
            return try respond(request)
        }
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertEqual(serverFolders.compactMap { $0["id"] as? String }, [changed.id])
        let remaining = try XCTUnwrap(store.load()?.folderDeletions)
        XCTAssertEqual(remaining.map(\.folderID), [changed.id])
        XCTAssertEqual(remaining.first?.state, .conflict)
    }

    func testLegacyFolderRejectsContradictoryEmptyPreviews() async throws {
        let folder = try await folderFixture(two: false)
        let member: [String: Any] = ["id": itemID, "source": try data(server[0]).base64EncodedString(),
                                     "state": "queued", "alreadyTrashed": false]
        try legacyFile([], jobs: [false, true].map { empty -> [String: Any] in
            ["id": UUID().uuidString, "folderID": folder.id, "encryptedName": folder.encryptedName,
             "destination": "Trash", "members": empty ? [member] : [], "state": "queued", "emptyPreview": empty]
        })
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.isolatedPending.map(\.reason), [.malformed, .malformed])
        XCTAssertTrue(vault.pendingFolders.isEmpty)
    }

    func testLegacyConfirmedFolderMembersRemainUsableForBothDestinations() async throws {
        for destination in FolderEntryDestination.allCases {
            let folder = try await folderFixture(two: false)
            let preview = try vault.previewFolderDeletion(folder)
            _ = await vault.deleteFolder(preview, destination: destination)
            let job = try XCTUnwrap(vault.pendingFolders.first?.job)
            await vault.stopFolderDeletion(job)
            var reply = server[0]
            var member: [String: Any] = ["id": itemID, "source": preview.entries[0].source.base64EncodedString(),
                                         "state": "queued", "alreadyTrashed": false]
            if case .pendingMove(_, let payload) = job.members[0].state {
                reply = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
                member["payload"] = payload.base64EncodedString()
            } else { reply["deletedDate"] = revision }
            reply["revisionDate"] = "2026-10-13T00:00:00Z"
            member["confirmed"] = try data(reply).base64EncodedString()
            let raw: [String: Any] = ["id": job.id.uuidString, "folderID": folder.id, "encryptedName": folder.encryptedName,
                                       "destination": destination.rawValue, "members": [member], "state": "queued"]
            try legacyFile([], jobs: [raw, ["broken": true]])
            let before = server
            server = [reply]; disk = try cache(server)
            vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
            let migrated = try XCTUnwrap(vault.pendingFolders.first?.job)
            XCTAssertEqual(migrated.completed, 1)
            XCTAssertEqual(vault.isolatedPending.count, 1)
            await vault.stopFolderDeletion(migrated)
            await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
            XCTAssertNil(try store.load())
            server = before
        }
    }

    func testMigrationRetainsAConfirmedReplyAlongsideAnUncertainWrite() async throws {
        let folder = try await folderFixture()
        let members = try server.enumerated().map { index, entry -> [String: Any] in
            var member: [String: Any] = ["id": try XCTUnwrap(entry["id"]), "source": try data(entry).base64EncodedString(),
                "state": index == 1 ? "uncertain" : "queued", "alreadyTrashed": false]
            if index == 0 {
                server[0]["deletedDate"] = revision
                member["confirmed"] = try data(server[0]).base64EncodedString()
            }
            return member
        }
        try legacyFile([], jobs: [["id": UUID().uuidString, "folderID": folder.id, "encryptedName": folder.encryptedName,
            "destination": FolderEntryDestination.trash.rawValue, "members": members, "state": "queued"]])
        disk = try cache(server)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let job = try XCTUnwrap(vault.pendingFolders.first?.job)
        XCTAssertEqual(job.completed, 1)
        XCTAssertTrue(job.members[1].state.submitted)
        XCTAssertEqual(job.effectiveState, .uncertain)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 0)
    }

    func testPayloadLimitAppliesToAdmissionAndReplacementButNotStateOrDiscard() async throws {
        try await enqueue()
        var queue = try XCTUnwrap(store.load())
        let draft = queue.changes[0]
        let path = try store.url(draft.id)
        let initial = try Data(contentsOf: path)
        let limit = draft.payload.count
        let small = VaultPendingStore(directory: directory, limit: limit - 1)
        XCTAssertThrowsError(try small.admit(.draft(draft), in: queue))
        XCTAssertEqual(try Data(contentsOf: path), initial)
        let exact = VaultPendingStore(directory: directory, limit: limit)
        try exact.admit(.draft(draft), in: queue)
        queue.changes[0].state = .uncertain
        try exact.put(.draft(queue.changes[0]), in: queue)
        XCTAssertEqual(try exact.load()?.changes.first?.state, .uncertain)
        queue.changes[0].payload.append(32)
        XCTAssertThrowsError(try exact.admit(.draft(queue.changes[0]), in: queue))
        XCTAssertEqual(try exact.load()?.changes.first?.payload, draft.payload)
        vault.lock(); vault = session(limit: 1); await vault.unlock(password: TEST_PASSWORD)
        await vault.discardPendingChange(try XCTUnwrap(vault.pendingItems.first).snapshot)
        XCTAssertNil(try store.load())
    }

    func testExactlyFullDraftCanPublishOrConflict() async throws {
        try await enqueue()
        let limit = try XCTUnwrap(store.load()).payloadSize
        vault.lock(); vault = session(limit: limit); await vault.unlock(password: TEST_PASSWORD)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1)
        XCTAssertNil(try store.load())
    }

    func testFolderOnlyCountAndMixedPendingOperations() async throws {
        let folder = try await folderFixture()
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        XCTAssertEqual(vault.pendingOperationCount, 1)
        XCTAssertTrue(vault.hasPendingChanges)
        XCTAssertNil(vault.pendingIssue)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            let view = VStack {
                VaultSyncStatus(vault: vault)
                #if os(macOS)
                VaultSidebar(vault: vault, nav: VaultNavigation(), lock: {}).frame(width: 220, height: 640)
                #else
                if UIDevice.current.userInterfaceIdiom == .pad {
                    HStack {
                        VaultSidebar(vault: vault, nav: VaultNavigation(), lock: {}).frame(width: 260)
                        SettingsGroups(vault: vault, lock: {})
                    }
                } else { SettingsGroups(vault: vault, lock: {}) }
                #endif
            }.padding().background(.background)
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "R19 counts \(name)")
        }
        try await enqueue(existing: false)
        XCTAssertEqual(vault.pendingOperationCount, 2)
        XCTAssertNil(vault.pendingIssue)
    }

    func testMalformedFilesCannotBlockRewrapPublicationOrIndividualDiscard() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        try await enqueue(existing: false)
        let draftID = try XCTUnwrap(vault.pendingItems.first?.id)
        let jobID = try XCTUnwrap(vault.pendingFolders.first?.id)
        let broken = try store.ops.appendingPathComponent("broken.json")
        let bytes = Data([0xff, 0x7b, 0x0a])
        try bytes.write(to: broken)
        let other = try store.ops.appendingPathComponent("other.json")
        try Data("{}".utf8).write(to: other)
        try await changeMasterPassword()
        XCTAssertEqual(vault.isolatedPending.count, 2)
        XCTAssertTrue(vault.hasPublishablePendingChanges)
        let issue = try XCTUnwrap(vault.isolatedPending.first { $0.filename == "broken.json" })
        XCTAssertEqual(issue.digest, SHA256.hash(data: bytes))
        for id in [jobID, draftID] {
            let raw = try Data(contentsOf: store.url(id))
            let file = try JSONDecoder().decode(VaultPendingStore.Record.self, from: raw)
            XCTAssertEqual(file.encryptedKey, disk.encryptedKey)
        }
        online = true; await vault.sync(automatic: true)
        XCTAssertEqual(writes, 3)
        XCTAssertEqual(try Data(contentsOf: broken), bytes)
        XCTAssertTrue(vault.hasPendingChanges)
        XCTAssertFalse(vault.hasPublishablePendingChanges)
        await vault.sync(automatic: true)
        let unchanged = await vault.sync(automatic: true)
        XCTAssertEqual(unchanged, .unchanged)
        await vault.signOut()
        XCTAssertTrue(vault.isUnlocked)
        await vault.discardIsolated(issue)
        XCTAssertFalse(FileManager.default.fileExists(atPath: broken.path))
        XCTAssertEqual(try Data(contentsOf: other), Data("{}".utf8))
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        await vault.signOut(clearLocalData: {})
        XCTAssertFalse(try FileManager.default.fileExists(atPath: store.root.path))
    }

    func testDiscardRequiresCurrentDigestAndLeaseAndNeverRewritesSiblings() async throws {
        try await enqueue()
        let sibling = try store.url(XCTUnwrap(vault.pendingItems.first).id)
        let broken = try store.ops.appendingPathComponent("broken.json")
        try Data([0xff]).write(to: broken)
        vault.lock(); vault = session(limit: 1); await vault.unlock(password: TEST_PASSWORD)
        let old = try XCTUnwrap(vault.isolatedPending.first)
        let attrs = try FileManager.default.attributesOfItem(atPath: sibling.path)
        let lease = try recovery.acquire()
        await vault.discardIsolated(old)
        lease.release()
        XCTAssertTrue(FileManager.default.fileExists(atPath: broken.path))
        try Data([0xfe]).write(to: broken)
        await vault.discardIsolated(old)
        XCTAssertEqual(try Data(contentsOf: broken), Data([0xfe]))
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertFalse(FileManager.default.fileExists(atPath: broken.path))
        let after = try FileManager.default.attributesOfItem(atPath: sibling.path)
        XCTAssertEqual(attrs[.systemFileNumber] as? NSNumber, after[.systemFileNumber] as? NSNumber)
        XCTAssertEqual((after[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: store.ops.path)[.posixPermissions] as? Int, 0o700)
    }

    func testMalformedQueueStillRefusesBrokenEnvelopeAndWrongAccount() async throws {
        try await enqueue()
        let path = try store.root.appendingPathComponent("account.json")
        let bytes = try Data(contentsOf: path)
        try Data("{}".utf8).write(to: path)
        XCTAssertThrowsError(try store.load())
        await vault.signOut()
        XCTAssertTrue(vault.isUnlocked)
        try bytes.write(to: path)
        serverAccountID = UUID().uuidString
        XCTAssertThrowsError(try store.load()?.validateAccount(vault: cache(server)))
    }

    private func changeMasterPassword() async throws {
        let update = try await sdk.crypto().makeUpdatePassword(newPassword: "public-new-master-password")
        disk = try cache(server, key: update.newKey)
        vault.lock(); vault = session(); await vault.unlock(password: "public-new-master-password")
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
    }

    func testRewrapIsolatesDamagedDraftAndPreservesLoginAndFolderJob() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .noFolder)
        try await enqueue(existing: false)
        var queue = try XCTUnwrap(store.load())
        let valid = try XCTUnwrap(queue.changes.first)
        let job = try XCTUnwrap(queue.folderDeletions.first)
        let damaged = VaultPendingChanges.Change(id: UUID(), kind: .create, payload: Data("broken".utf8))
        queue.changes.insert(damaged, at: 0)
        try seed(queue)
        try await changeMasterPassword()
        let stored = try XCTUnwrap(store.load())
        XCTAssertEqual(stored.account.encryptedKey, disk.encryptedKey)
        XCTAssertEqual(stored.changes.map(\.payload), [damaged.payload, valid.payload])
        XCTAssertEqual(stored.folderDeletions.first?.members, job.members)
        XCTAssertEqual(vault.pendingItems.map(\.id), [valid.id])
        XCTAssertEqual(vault.pendingFolders.map(\.id), [job.id])
        XCTAssertEqual(vault.isolatedPending.map(\.id), [damaged.id])
        let issue = try XCTUnwrap(vault.isolatedPending.first)
        XCTAssertEqual(issue.reason, .damaged)
        await vault.discardIsolated(issue)
        XCTAssertEqual(try store.load()?.changes.map(\.id), [valid.id])
        XCTAssertEqual(try store.load()?.folderDeletions.map(\.id), [job.id])
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 3)
        XCTAssertNil(try store.load())
    }

    func testUnreadableLegacyDraftWithoutKeyProofNeverClaimsRotation() async throws {
        try await enqueue()
        var queue = try XCTUnwrap(store.load())
        queue.account.userKeyID = nil
        var raw = try XCTUnwrap(JSONSerialization.jsonObject(with: queue.changes[0].payload) as? [String: Any])
        raw["key"] = "corrupt"
        queue.changes[0].payload = try data(raw)
        try seed(queue)
        try await changeMasterPassword()
        XCTAssertEqual(vault.isolatedPending.map(\.reason), [.unreadable])
        XCTAssertTrue(vault.pendingItems.isEmpty)
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertNil(try store.load())
    }

    func testBrokenServerReviewKeepsReadableDraftForNewComparison() async throws {
        try await enqueue()
        var queue = try XCTUnwrap(store.load())
        queue.changes[0] = .init(id: queue.changes[0].id,
            kind: .update(itemID: itemID, revision: revision, reviewedServer: Data("corrupt comparison".utf8)),
            payload: queue.changes[0].payload)
        try seed(queue)
        try await changeMasterPassword()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        XCTAssertEqual(pending.state, .conflict)
        XCTAssertEqual(pending.item.password, draft.password)
        XCTAssertEqual(try store.load()?.changes.first?.reviewedServer, queue.changes[0].reviewedServer)
        XCTAssertTrue(vault.isolatedPending.isEmpty)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 0)
        XCTAssertNoThrow(try vault.conflictReview(for: pending))
    }

    func testUnsupportedDraftRequiresExactReviewAndBlocksSignOutUntilDiscarded() async throws {
        try await enqueue(existing: false)
        var queue = try XCTUnwrap(store.load())
        let valid = queue.changes[0]
        func databaseEdit() async throws -> Data {
            let payload = try await databasePayload()
            var database = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            database["id"] = itemID
            database["revisionDate"] = revision
            return try data(database)
        }
        let unsupported = VaultPendingChanges.Change(id: UUID(), kind: .update(itemID: itemID, revision: revision),
                                                      payload: try await databaseEdit(), state: .conflict)
        queue.changes.append(unsupported)
        try seed(queue); await vault.refreshPendingChanges()
        let issue = try XCTUnwrap(vault.isolatedPending.first)
        XCTAssertEqual(issue.kind, .draft)
        XCTAssertEqual(issue.id, unsupported.id)
        XCTAssertEqual(issue.editVersion, unsupported.editVersion)
        XCTAssertEqual(issue.itemID, itemID)
        XCTAssertEqual(issue.state, .conflict)
        XCTAssertEqual(issue.reason, .database)
        XCTAssertFalse(String(describing: issue).contains(draft.password))
        let lease = try recovery.acquire()
        await vault.discardIsolated(issue)
        lease.release()
        XCTAssertNotNil(vault.error)
        XCTAssertEqual(try store.load()?.changes.count, 2)
        // The metadata is identical. Even a change to the encrypted bytes alone
        // must invalidate the review, including when both versions fail to open.
        queue.changes[1].payload = try await databaseEdit()
        XCTAssertNotEqual(queue.changes[1].payload, unsupported.payload)
        try seed(queue)
        await vault.discardIsolated(issue)
        XCTAssertNotNil(vault.error)
        XCTAssertEqual(try store.load()?.changes.map(\.id), [valid.id, unsupported.id])
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertEqual(try store.load()?.changes.map(\.id), [valid.id])
        queue.changes = [unsupported]
        try seed(queue); await vault.refreshPendingChanges()
        var cleared = false
        await vault.signOut(clearLocalData: { cleared = true })
        XCTAssertFalse(cleared); XCTAssertTrue(vault.isUnlocked)
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertNil(try store.load()); XCTAssertFalse(vault.hasPendingChanges)
        await vault.signOut(clearLocalData: { cleared = true })
        XCTAssertTrue(cleared); XCTAssertFalse(vault.isUnlocked); XCTAssertNil(vault.cache)
    }

    func testDamagedFolderMemberIsolatedAcrossRewrapAndCheckedOnDiscard() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        try await enqueue(existing: false)
        var queue = try XCTUnwrap(store.load())
        var job = try XCTUnwrap(queue.folderDeletions.first)
        let original = job
        job = corruptMember(job, .pendingTrash(source: Data("bad source".utf8)))
        queue.folderDeletions = [job]
        try seed(queue) // Inject invalid disk data outside the validated writer.
        try await changeMasterPassword()
        let issue = try XCTUnwrap(vault.isolatedPending.first)
        XCTAssertEqual(issue.kind, .folder)
        XCTAssertEqual(issue.itemID, folder.id)
        XCTAssertEqual(issue.id, job.id)
        XCTAssertEqual(issue.state, job.state)
        XCTAssertEqual(issue.reason, .damaged)
        XCTAssertTrue(vault.pendingFolders.isEmpty)
        XCTAssertEqual(vault.pendingItems.count, 1)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "Isolated folder \(name)")
        }
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1); XCTAssertEqual(serverFolders.count, 1)
        queue = try XCTUnwrap(store.load())
        // Replacing the damaged job must invalidate the old discard dialog.
        queue.folderDeletions = [original]
        try seed(queue)
        await vault.discardIsolated(issue)
        XCTAssertNotNil(vault.error)
        XCTAssertEqual(vault.pendingFolders.map(\.id), [job.id])
        queue.folderDeletions = [job]; try seed(queue); await vault.refreshPendingChanges()
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertNil(try store.load())
        XCTAssertEqual(writes, 1)
    }

    func testConflictReloadClearsTypedTagAndInvalidFieldsBeforeSave() throws {
        let item = try XCTUnwrap(vault.items.first)
        var properties = EntryProperties(item: item)
        properties.fields.append(CustomFieldDraft(name: VaultTags.fieldName))
        XCTAssertNotNil(properties.reservedNameIssue)
        var text = "Local tag"
        properties = EntryProperties(reloading: item, clearing: &text)
        XCTAssertTrue(text.isEmpty)
        XCTAssertNil(properties.reservedNameIssue)
        XCTAssertNil(properties.commitTypedTag(&text))
        XCTAssertEqual(properties.tags, item.tags)
    }

    // V9: a master password or KDF change re-wraps the same user key.
    func testMasterPasswordChangeKeepsQueueAfterSDKProofAndPublishes() async throws {
        try await enqueue()
        let original = try XCTUnwrap(store.load())
        let update = try await sdk.crypto().makeUpdatePassword(newPassword: "public-new-master-password")
        XCTAssertNotEqual(update.newKey, MASTER_KEY_WRAPPED_USER_KEY)
        disk = try cache(server, key: update.newKey) // What a sign-in with the new password stores.
        vault.lock(); vault = session(); await vault.unlock(password: "public-new-master-password")
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        XCTAssertNil(vault.pendingIssue); XCTAssertTrue(vault.isolatedPending.isEmpty)
        XCTAssertEqual(vault.pendingItems.first?.item.password, draft.password)
        let adopted = try XCTUnwrap(store.load())
        XCTAssertEqual(adopted.account.encryptedKey, update.newKey)
        XCTAssertEqual(adopted.changes.map(\.payload), original.changes.map(\.payload)) // Ciphertext unchanged.
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges, vault.pendingIssue ?? "")
        XCTAssertEqual(vault.items.first?.password, draft.password)
    }

    // V9: a rotated user key cannot open the queue; it is refused with a way out online.
    func testRotatedAccountKeyRefusesQueueAndCanBeDiscardedOnline() async throws {
        try await enqueue()
        let fresh = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        let rotated = try fresh.auth().makeRegisterKeys(email: TEST_EMAIL, password: TEST_PASSWORD, kdf: .pbkdf2(iterations: 100_000))
        server = []
        disk = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: rotated.encryptedUserKey, encryptedPrivateKey: rotated.keys.private,
            sync: try data(["profile": ["id": serverAccountID], "ciphers": [] as [Any], "folders": [] as [Any]]), syncedAt: .now)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        let isolated = try XCTUnwrap(vault.isolatedPending.first)
        XCTAssertEqual(isolated.reason, .keyRotated)
        XCTAssertNotNil(vault.pendingIssue)
        XCTAssertEqual(try store.load()?.account.encryptedKey, MASTER_KEY_WRAPPED_USER_KEY)
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 0); XCTAssertNil(vault.syncIssue); XCTAssertTrue(vault.isUnlocked)
        await vault.discardIsolated(isolated)
        XCTAssertNil(vault.error); XCTAssertNil(try store.load())
        XCTAssertFalse(vault.hasPendingChanges); XCTAssertTrue(vault.isolatedPending.isEmpty)
    }

    // V10: the AutoFill extension may finish the recovery sync and clear the marker first.
    func testReviewFlagFollowsMarkerClearedByAnotherProcess() async throws {
        let key = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        online = true; lostReply = true
        let first = await vault.saveSSHKey(SSHKeyDraft(name: "Public key", replacement: key), itemID: nil, revision: nil)
        XCTAssertFalse(first); XCTAssertTrue(vault.sshSaveNeedsReview); XCTAssertFalse(vault.isUnlocked)
        lostReply = false
        disk = try cache(server); try recovery.clear() // Another process reconciled.
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? ""); XCTAssertFalse(vault.sshSaveNeedsReview)
        let other = try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let saved = await vault.saveSSHKey(SSHKeyDraft(name: "Public second key", replacement: other), itemID: nil, revision: nil)
        XCTAssertTrue(saved, vault.error ?? ""); XCTAssertEqual(writes, 2)
    }

    // V11: one change for a folder deleted on the server must not block the queue.
    func testDeletedServerFolderMarksOnlyThatChangeAsConflict() async throws {
        let folderID = UUID().uuidString.lowercased()
        let folder = try sdk.vault().folders().encrypt(folder: FolderView(id: folderID, name: "Public folder", revisionDate: .now))
        serverFolders = [["id": folderID, "name": folder.name, "revisionDate": "2026-10-12T00:00:00Z"]]
        disk = try cache(server); vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        var first = draft; first.name = "Public draft in folder"
        var properties = EntryProperties(); properties.folderID = folderID; first.properties = properties
        let queuedFirst = await vault.saveLogin(first, itemID: nil, revision: nil)
        var second = draft; second.name = "Public draft without folder"
        let queuedSecond = await vault.saveLogin(second, itemID: nil, revision: nil)
        XCTAssertTrue(queuedFirst && queuedSecond, vault.error ?? "")
        serverFolders = [] // Deleted on another device.
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1); XCTAssertTrue(vault.isUnlocked); XCTAssertNil(vault.syncIssue)
        XCTAssertTrue(vault.items.contains { $0.name == second.name })
        XCTAssertEqual(vault.pendingItems.count, 1); XCTAssertEqual(vault.pendingItems.first?.state, .conflict)
        // Keep as new drops the missing folder, so the copy can sync.
        await vault.keepPendingAsNew(try XCTUnwrap(vault.pendingItems.first).snapshot); await vault.sync(force: true)
        XCTAssertEqual(writes, 2); XCTAssertFalse(vault.hasPendingChanges, vault.pendingIssue ?? "")
        XCTAssertEqual(vault.items.filter { $0.name == first.name }.map(\.folderID), [nil])
    }

    // V12: an online save rebases on a newer cache another process wrote.
    func testOnlineSaveKeepsNewerCacheWrittenByAnotherProcess() async throws {
        var other = draft; other.name = "Public entry saved by AutoFill"
        let payload = try await LoginDraft.payload(raw: nil, draft: other, client: sdk)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        let otherID = UUID().uuidString.lowercased()
        object["id"] = otherID; object["revisionDate"] = revision
        server.append(object); disk = try cache(server) // Written after this session loaded its cache.
        online = true
        let saved = await vault.saveLogin(draft, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? ""); XCTAssertEqual(writes, 1)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: disk.sync) as? [String: Any])
        let ids = Set((root["ciphers"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String })
        XCTAssertEqual(ids, [itemID, otherID])
        XCTAssertTrue(vault.items.contains { $0.id == otherID })
        XCTAssertEqual(vault.items.first { $0.id == itemID }?.password, draft.password)
    }
}

private final class OfflineProtocol: URLProtocol, @unchecked Sendable {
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
