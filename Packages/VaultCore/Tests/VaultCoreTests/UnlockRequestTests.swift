import XCTest
import LocalAuthentication
import BitwardenSdk
@testable import VaultCore

@MainActor final class UnlockRequestTests: UnlockRequestFixture {
    func testCancelledPasswordUnlockCannotPublishAndRetryWorks() async throws {
        let session = try fixture(), request = VaultUnlockRequest()
        let attempt = Task { await session.unlock(password: TEST_PASSWORD, request: request) }
        while !session.busy { await Task.yield() }
        // Invalidation alone must suffice even when the SDK ignores Task cancellation.
        request.invalidate()
        let result = await attempt.value
        XCTAssertFalse(result); XCTAssertFalse(session.isUnlocked); XCTAssertTrue(session.items.isEmpty)
        let retry = await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(retry)
        session.lock()
    }

    func testTaskCancellationCannotPublishUnlock() async throws {
        let session = try fixture()
        let attempt = Task { await session.unlock(password: TEST_PASSWORD) }
        while !session.busy { await Task.yield() }
        attempt.cancel()
        let result = await attempt.value
        XCTAssertFalse(result); XCTAssertFalse(session.isUnlocked)
    }

    func testFailedRequestUnlockCannotLockTheExistingSession() async throws {
        let session = try fixture()
        let unlocked = await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(unlocked)
        let stale = VaultUnlockRequest()
        let failed = await session.unlock(password: "public-wrong-password", request: stale)
        XCTAssertFalse(failed); XCTAssertTrue(session.isUnlocked); XCTAssertFalse(session.ownsUnlockedSession(stale))
        session.cancelUnlock(stale) // A late cancel of the failed request.
        XCTAssertTrue(session.isUnlocked)
        session.lock()
    }

    func testUnrelatedUnlockIsNotCancelledOrBorrowed() async throws {
        let session = try fixture()
        let unrelated = Task { await session.unlock(password: TEST_PASSWORD) }
        while !session.busy { await Task.yield() }
        let request = VaultUnlockRequest()
        let borrowed = await session.unlock(password: TEST_PASSWORD, request: request)
        XCTAssertFalse(borrowed)
        session.cancelUnlock(request)
        let result = await unrelated.value
        XCTAssertTrue(result); XCTAssertTrue(session.isUnlocked)
        session.lock()
    }

    func testReadUsesExactContextAndDelayedReadCannotUnlockAfterCancellation() async throws {
        let session = try fixture(), request = VaultUnlockRequest()
        let entered = expectation(description: "read entered")
        let release = DispatchSemaphore(value: 0)
        let context = VaultAuthenticationContext(value: request.context)
        session.readUnlockKey = { received, _, evaluation in
            XCTAssertTrue(received === context.value)
            evaluation(true)
            defer { evaluation(false) }
            entered.fulfill(); release.wait()
            return "public-invalid-key"
        }
        let attempt = Task { await session.unlock(request: request) }
        await fulfillment(of: [entered], timeout: 2)
        session.cancelUnlock(request)
        release.signal()
        let result = await attempt.value
        XCTAssertFalse(result); XCTAssertFalse(session.isUnlocked)
    }

    func testWrongPasswordAndVerificationDoNotReplaceSession() async throws {
        let session = try fixture()
        let wrong = await session.unlock(password: "wrong-public-password")
        XCTAssertFalse(wrong); XCTAssertFalse(session.isUnlocked)
        let unlocked = await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(unlocked)
        let request = VaultUnlockRequest()
        let rejected = await session.verifyMasterPassword("wrong-public-password", request: request)
        XCTAssertFalse(rejected); XCTAssertTrue(session.isUnlocked)
        let verified = await session.verifyMasterPassword(TEST_PASSWORD, request: request)
        XCTAssertTrue(verified)
        session.lock()
    }
}
