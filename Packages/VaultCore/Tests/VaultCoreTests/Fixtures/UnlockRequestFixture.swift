import XCTest
@testable import VaultCore

/// Setup shared by the hostless UnlockRequestTests and the app-hosted HostConfigurationTests.
@MainActor class UnlockRequestFixture: XCTestCase {
    func fixture() throws -> VaultSession {
        let session = isolatedVaultSession()
        session.cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": []]), syncedAt: .now)
        return session
    }
}
