import XCTest
import BitwardenSdk
@testable import VaultCore

/// Real PBKDF2 at the production minimum and default. Every other suite can then reuse the results.
final class FixtureKeyTests: XCTestCase {
    private func derivedKey(iterations: UInt32, wrappedKey: String, privateKey: String,
                            password: String = TEST_PASSWORD) async throws -> String {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = try KDFSettings(kdf: 0, kdfIterations: iterations, kdfMemory: nil, kdfParallelism: nil).sdkValue()
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: privateKey),
            method: .masterPasswordUnlock(password: password, masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: kdf, masterKeyWrappedUserKey: wrappedKey, salt: TEST_EMAIL)), upgradeToken: nil))
        return try await client.crypto().getUserEncryptionKey()
    }

    func testPrecomputedKeyMatchesPBKDF2At100000Iterations() async throws {
        let key = try await derivedKey(iterations: 100_000, wrappedKey: MASTER_KEY_WRAPPED_USER_KEY, privateKey: PRIVATE_KEY)
        XCTAssertEqual(key, TEST_USER_KEY)
    }

    func testPrecomputedOrganizationAccountKeyMatchesPBKDF2At600000Iterations() async throws {
        let key = try await derivedKey(iterations: 600_000, wrappedKey: ORG_TEST_WRAPPED_KEY, privateKey: ORG_TEST_PRIVATE_KEY)
        XCTAssertEqual(key, ORG_TEST_USER_KEY)
    }

    func testWrongPasswordOrIterationCountCannotUnwrapTheKey() async {
        for (iterations, password) in [(UInt32(100_000), "wrong-public-password"), (100_001, TEST_PASSWORD)] {
            do {
                _ = try await derivedKey(iterations: iterations, wrappedKey: MASTER_KEY_WRAPPED_USER_KEY,
                                         privateKey: PRIVATE_KEY, password: password)
                XCTFail("Unwrapped the user key with \(iterations) iterations")
            } catch {}
        }
    }

    /// The fast path must open the same vault, with the same 100,000-iteration account settings.
    @MainActor func testStoredKeyUnlockMatchesPasswordUnlock() async throws {
        let cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8), syncedAt: .now)
        let session = isolatedVaultSession(); session.cache = cache
        let password = await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(password)
        session.lock()
        let stored = await session.unlockFixture()
        XCTAssertTrue(stored); XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.cache, cache)
        session.lock()
    }
}
