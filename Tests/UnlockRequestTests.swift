import XCTest
import LocalAuthentication
import BitwardenSdk
@testable import Vault

@MainActor final class UnlockRequestTests: XCTestCase {
    private func fixture() throws -> VaultSession {
        let session = isolatedVaultSession()
        session.cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": []]), syncedAt: .now)
        return session
    }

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

    func testBiometricEvaluationPrecedesProtectedReadWithoutMetadataProbe() throws {
        let context = LAContext()
        var events: [String] = []
        var evaluated = false
        let value = try VaultKeychain.read("public-context-fixture", biometric: true, context: context,
            copyMatching: { query, result in
                let query = query as NSDictionary
                XCTAssertTrue((query[kSecUseAuthenticationContext] as? LAContext) === context)
                if query[kSecReturnAttributes] as? Bool == true {
                    // Reproduces the host failure: even ACL metadata requires UI.
                    events.append("metadata-denied")
                    return errSecInteractionNotAllowed
                }
                XCTAssertTrue(evaluated)
                XCTAssertTrue(context.interactionNotAllowed, "The data read must not raise a second UI")
                XCTAssertEqual(query[kSecReturnData] as? Bool, true)
                XCTAssertNil(query[kSecAttrAccessControl], "Do not replace or override the stored ACL")
                XCTAssertNil(query[kSecUseAuthenticationUI])
                events.append("protected-read")
                result?.pointee = Data("public-fixture".utf8) as CFData
                return errSecSuccess
            }, evaluate: { received, policy, _ in
                XCTAssertTrue(received === context)
                XCTAssertEqual(policy, .deviceOwnerAuthenticationWithBiometrics)
                XCTAssertFalse(context.interactionNotAllowed, "Embedded evaluation must allow user interaction")
                events.append("biometric-evaluation")
                evaluated = true
            })
        XCTAssertEqual(value, "public-fixture")
        XCTAssertEqual(events, ["biometric-evaluation", "protected-read"])
        XCTAssertFalse(context.interactionNotAllowed, "Restore the caller's context configuration")
    }

    func testDeniedBiometricEvaluationNeverQueriesKeychain() throws {
        let context = LAContext()
        var queries = 0
        XCTAssertThrowsError(try VaultKeychain.read("public-denied-fixture", biometric: true, context: context,
            copyMatching: { _, _ in
                queries += 1
                return errSecAuthFailed
            }, evaluate: { _, _, _ in throw LAError(.authenticationFailed) }))
        XCTAssertEqual(queries, 0)
        XCTAssertFalse(context.interactionNotAllowed)
    }

    func testStoredACLCanRejectFreshBiometricsWithoutAnotherPromptOrUnlock() async throws {
        // Inject the Security boundary: policy success cannot make a missing,
        // enrollment-invalidated or otherwise denied stored item readable.
        // Physical enrollment invalidation is separate hardware acceptance.
        for status in [errSecItemNotFound, errSecAuthFailed, errSecInteractionNotAllowed] {
            let session = try fixture(), request = VaultUnlockRequest()
            session.readUnlockKey = { context, reason, evaluation in
                try VaultKeychain.read("public-enrollment-fixture", biometric: true, reason: reason,
                    context: context, evaluationChanged: evaluation,
                    copyMatching: { query, _ in
                        let values = query as NSDictionary
                        XCTAssertEqual(values[kSecReturnData] as? Bool, true)
                        XCTAssertTrue((values[kSecUseAuthenticationContext] as? LAContext) === context)
                        XCTAssertTrue(context?.interactionNotAllowed == true)
                        XCTAssertNil(values[kSecAttrAccessControl])
                        return status
                    }, evaluate: { _, policy, _ in
                        XCTAssertEqual(policy, .deviceOwnerAuthenticationWithBiometrics)
                        // Current biometrics succeed, but the item's original ACL
                        // remains authoritative. No stored item is created here.
                    })
            }
            let allowed = await session.unlock(request: request)
            XCTAssertFalse(allowed); XCTAssertFalse(session.isUnlocked)
            XCTAssertTrue(session.items.isEmpty)
        }
    }

    func testOrdinaryBiometricReadKeepsExistingKeychainDrivenFlow() throws {
        let value = try VaultKeychain.read("public-ordinary-fixture", biometric: true,
            copyMatching: { query, result in
                let context = try? XCTUnwrap((query as NSDictionary)[kSecUseAuthenticationContext] as? LAContext)
                XCTAssertFalse(context?.interactionNotAllowed == true)
                result?.pointee = Data("public-fixture".utf8) as CFData
                return errSecSuccess
            }, evaluate: { _, _, _ in XCTFail("Only request-owned reads explicitly preauthenticate") })
        XCTAssertEqual(value, "public-fixture")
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
