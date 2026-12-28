import XCTest
import LocalAuthentication
@testable import VaultCore

/// VaultCore reads the Keychain group and app identity from the main bundle. Without a host app
/// these would fail, or pass before they reach the code they check.
@MainActor final class HostConfigurationTests: UnlockRequestFixture {
    func testSessionPreferenceDefaultsAreIsolatedInTestHosts() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let recovery = VaultWriteRecovery(directory: root)
        // Exercise the preference defaults without opening live storage or credentials.
        let session = VaultSession(updatesAutoFillIndex: false, recovery: recovery,
            loadCache: { nil }, refreshToken: { nil })
        XCTAssertTrue(session.hasIsolatedPreferenceDefaults)
        guard session.hasIsolatedPreferenceDefaults else { return }
        session.biometricEnabled = true
        session.lock()
        await session.signOut()
        XCTAssertNil(session.error)
        XCTAssertFalse(session.biometricEnabled)

        let name = "vault-session-" + UUID().uuidString
        let suite = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { suite.removePersistentDomain(forName: name) }
        suite.set(true, forKey: "biometricEnabled")
        var revoked = false
        let injected = VaultSession(updatesAutoFillIndex: false, preferences: suite,
            revokeSafariSession: { revoked = true }, recovery: recovery,
            loadCache: { nil }, refreshToken: { nil }, localPreferences: nil)
        XCTAssertTrue(injected.biometricEnabled)
        await injected.signOut()
        XCTAssertNil(injected.error)
        XCTAssertEqual(suite.object(forKey: "biometricEnabled") as? Bool, false)
        XCTAssertTrue(revoked)
    }

    func testProtectedKeychainUpdateRetainsSingleItem() throws {
        let account = "security-public-" + UUID().uuidString
        defer { try? VaultKeychain.delete(account) }
        try VaultKeychain.save("first-public-value", account: account)
        try VaultKeychain.save("second-public-value", account: account)
        XCTAssertEqual(try VaultKeychain.read(account), "second-public-value")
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
}
