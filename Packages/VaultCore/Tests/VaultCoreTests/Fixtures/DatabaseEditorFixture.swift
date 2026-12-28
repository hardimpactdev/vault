import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless DatabaseEditorTests and the app-hosted DatabaseEditorViewTests.
class DatabaseEditorFixture: XCTestCase {
    static func sdk() async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(
                password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf,
                    masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        return client
    }

    static func draft(_ connection: DatabaseConnection) -> RecordDraft {
        var draft = RecordDraft(kind: .secureNote)
        draft.name = "Public database"; draft.notes = "Public fixture"
        draft.database = connection
        return draft
    }

    static func decrypt(_ payload: Data, client: Client) async throws -> CipherView {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        return try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
    }
}
