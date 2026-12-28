import XCTest
import BitwardenSdk
@testable import VaultCore

// The user keys that PBKDF2 unwraps from the public vectors, precomputed so that tests about
// something else do not repeat the derivation. FixtureKeyTests derives both at the full
// iteration count and compares. Test credentials only, never a user vault.
let TEST_USER_KEY = "w2LO+nwV4oxwswVYCxlOfRUseXfvU03VzvKQHrqeklPgiMZrspUe6sOBToCnDn9Ay0tuCBn8ykVVRb7PWhub2Q=="
let ORG_TEST_USER_KEY = "bYCsk857hl8QJJtxyRK65tjUrbxKC4aDifJpsml+NIv4W9cVgFvi3qVD+yJTUU2T4UwNKWYtt9pqWf7Q+2WCCg=="

private let userKeys = [MASTER_KEY_WRAPPED_USER_KEY: TEST_USER_KEY, ORG_TEST_WRAPPED_KEY: ORG_TEST_USER_KEY]

/// An SDK client for the public account, unlocked with its stored user key. `strict` turns on
/// the cipher checks the app always uses.
func fixtureClient(userID: String = "00000000-0000-0000-0000-000000000001", privateKey: String = PRIVATE_KEY,
                   userKey: String = TEST_USER_KEY, kdf: Kdf = .pbkdf2(iterations: 100_000),
                   strict: Bool = false) async throws -> Client {
    let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
    client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
    if strict { try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true]) }
    try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
        userId: userID, kdfParams: kdf, email: TEST_EMAIL, accountCryptographicState: .v1(privateKey: privateKey),
        method: .decryptedKey(decryptedUserKey: userKey), upgradeToken: nil))
    return client
}

extension VaultSession {
    /// Unlocks the public account through the app's stored-key path, which skips only PBKDF2.
    /// Tests about passwords, KDF settings or unlock cancellation must call `unlock(password:)`.
    @discardableResult
    func unlockFixture(request: VaultUnlockRequest? = nil) async -> Bool {
        // A rotated or rewrapped account key has no precomputed value.
        guard let wrapped = cache?.encryptedKey, let key = userKeys[wrapped] else {
            return await unlock(password: TEST_PASSWORD, request: request)
        }
        let read = readUnlockKey
        readUnlockKey = { _, _, _ in key }
        defer { readUnlockKey = read }
        return await unlock(request: request)
    }
}
