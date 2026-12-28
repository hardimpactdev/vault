import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless DatabaseEditorTests and the app-hosted DatabaseEditorViewTests.
class DatabaseEditorFixture: XCTestCase {
    static func sdk() async throws -> Client {
        try await fixtureClient()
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
