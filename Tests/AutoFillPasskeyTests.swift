import XCTest
import BitwardenSdk
@testable import VaultCore

/// AutoFill extension contracts. Both app targets run them, because iOS and macOS link different
/// SDK binaries and the Mac also answers for its desktop session.
@MainActor final class AutoFillPasskeyTests: PasskeyUpdateFixture {
    func testAutoFillPasskeyAndDesktopReceiptRejectNewSnapshotInSameEpoch() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        let file = directory.appendingPathComponent("vault-v1.json")
        try VaultStorage.save(cache(created.payload), to: file)
        func provider() -> VaultSession {
            VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
                readScope: .autoFill(recordID: nil), recovery: recovery,
                loadCache: { try VaultStorage.loadSharedWithoutMigration(from: file) },
                credentials: .init(read: { nil }, save: { _ in }, delete: { _ in }, deleteCache: {}), localPreferences: nil)
        }
        let vault = provider(), receiver = provider()
        await vault.unlockFixture()
        defer { vault.lock() }
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [created.result.credentialId], freshlyVerified: true)
        await vault.loadPasskeys(for: assertion)
        let selected = try XCTUnwrap(vault.passkeys.first)
        let signed = await vault.assertPasskey(id: selected.id, request: assertion)
        XCTAssertNotNil(signed)
        let receipt = try XCTUnwrap(vault.providerReceipt())
        XCTAssertTrue(receiver.acceptsProviderReceipt(receipt))
        #if os(macOS)
        let authorized = try vault.passkeySessionAuthorization()
        let broker = NativePasskeyProviderBroker(vault: vault)
        let ceremony = NativePasskeyCeremony(creating: false, rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: assertion.allowedIDs, userHandle: request.userHandle)
        let pending = await broker.handle(.init(ceremony: ceremony))
        XCTAssertEqual(pending.status, "ready")
        #endif
        // The original login has the same ID and revision, but no passkey.
        try VaultStorage.save(cache(raw), to: file)
        let stale = await vault.assertPasskey(id: selected.id, request: assertion)
        XCTAssertNil(stale)
        XCTAssertFalse(receiver.acceptsProviderReceipt(receipt))
        #if os(macOS)
        let allowed = await authorized()
        XCTAssertFalse(allowed)
        let result = await broker.handle(.init(ceremony: ceremony, token: pending.token, selectedID: selected.id, completing: true))
        XCTAssertNil(result.signature)
        XCTAssertNotEqual(result.status, "ok")
        #endif
    }

    func testAutoFillPasskeyCannotCompleteAfterSharedEpochInvalidation() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = created.payload
        disk = try cache(raw)
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
            readScope: .autoFill(recordID: nil), recovery: recovery, loadCache: { self.disk },
            credentials: .init(read: { nil }, save: { _ in }, delete: { _ in }, deleteCache: {}), localPreferences: nil)
        await vault.unlockFixture()
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [created.result.credentialId], freshlyVerified: true)
        await vault.loadPasskeys(for: assertion)
        let selected = try XCTUnwrap(vault.passkeys.first)
        // No notification. The provider must notice at the SDK release boundary.
        try VaultRevocations(directory: directory).save(.init())
        let stale = await vault.assertPasskey(id: selected.id, request: assertion)
        XCTAssertNil(stale)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertTrue(vault.passkeys.isEmpty)
    }

    func testAutoFillRefreshesMissingPasskeyCreatedOnAnotherDevice() async throws {
        let vault = try await openSession()
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request,
            existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        // The server changes after the phone has unlocked its older cache.
        raw = created.payload
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [created.result.credentialId])
        await vault.loadAutoFillPasskeys(for: assertion)
        XCTAssertEqual(vault.passkeys.map(\.info.credentialId), [created.result.credentialId])
        XCTAssertEqual(writes, 1); XCTAssertEqual(puts, 0)
        XCTAssertNil(vault.syncIssue)
    }

    func testAutoFillKeepsCachedPasskeysWithoutNetwork() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request,
            existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = created.payload
        let vault = try await openSession()
        PasskeyUpdateProtocol.handler = { _ in XCTFail("Cached passkey should not require network"); throw URLError(.notConnectedToInternet) }
        await vault.loadAutoFillPasskeys(for: PasskeyRequest(rpID: request.rpID,
            clientDataHash: request.clientDataHash, allowedIDs: [created.result.credentialId]))
        XCTAssertEqual(vault.passkeys.count, 1)
        XCTAssertEqual(writes, 0)
    }

    func testAutoFillMissingPasskeyOfflineReportsSyncIssue() async throws {
        let vault = try await openSession()
        PasskeyUpdateProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        await vault.loadAutoFillPasskeys(for: PasskeyRequest(rpID: request.rpID,
            clientDataHash: request.clientDataHash, allowedIDs: []))
        XCTAssertTrue(vault.passkeys.isEmpty)
        XCTAssertEqual(vault.syncIssue, .offline)
        XCTAssertTrue(vault.isUnlocked); XCTAssertEqual(writes, 0)
    }
}
