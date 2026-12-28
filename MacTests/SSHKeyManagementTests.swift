import XCTest
import AppKit
import Carbon
import BitwardenSdk
@testable import Vault
@testable import VaultCore

@MainActor final class SSHKeyManagementTests: XCTestCase {
    private func client() async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY),
            method: .masterPasswordUnlock(password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        return client
    }

    func testGenerateEncryptEditAndReplacePreservesOpaqueFields() async throws {
        let client = try await client()
        let key = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let original = try await SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Fixture", notes: "Original", replacement: key), client: client)
        XCTAssertFalse(String(decoding: original, as: UTF8.self).contains(key.privateKey))
        _ = try await SSHKeyDraft.verify(saved: original, payload: original, client: client)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: original) as? [String: Any])
        object["futureProperty"] = ["encrypted": "opaque-value"]
        object["favorite"] = true
        let source = try JSONSerialization.data(withJSONObject: object)
        let renamed = try await SSHKeyDraft.payload(raw: source, draft: SSHKeyDraft(name: "Renamed", notes: "Updated"), client: client)
        let edited = try XCTUnwrap(JSONSerialization.jsonObject(with: renamed) as? [String: Any])
        XCTAssertEqual(edited["key"] as? String, object["key"] as? String)
        XCTAssertEqual(edited["sshKey"] as? NSDictionary, object["sshKey"] as? NSDictionary)
        XCTAssertEqual(edited["futureProperty"] as? NSDictionary, object["futureProperty"] as? NSDictionary)
        XCTAssertEqual(edited["favorite"] as? Bool, true)
        XCTAssertEqual(edited["lastKnownRevisionDate"] as? String, object["revisionDate"] as? String)
        _ = try await SSHKeyDraft.verify(saved: renamed, payload: renamed, client: client)
        let replacement = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let replaced = try await SSHKeyDraft.payload(raw: renamed, draft: SSHKeyDraft(name: "Renamed", notes: "Updated", replacement: replacement), client: client)
        let cipher = try await SSHKeyDraft.verify(saved: replaced, payload: replaced, client: client)
        let decrypted = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        XCTAssertEqual(decrypted.sshKey?.publicKey, replacement.publicKey)
        XCTAssertNotEqual(decrypted.sshKey?.publicKey, key.publicKey)
        do {
            _ = try await SSHKeyDraft.verify(saved: original, payload: replaced, client: client)
            XCTFail("Stale server response must not verify")
        } catch {}
    }

    func testSDKImportAndEncryptedPassphraseErrorsAreSafe() async throws {
        let client = try await client()
        let key = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let imported = try SSHKeyDraft.imported(key.privateKey, password: nil, client: client)
        XCTAssertEqual(imported.fingerprint, key.fingerprint)
        XCTAssertEqual(imported.publicKey, key.publicKey)
        XCTAssertThrowsError(try SSHKeyDraft.imported(key.publicKey, password: nil, client: client))
        XCTAssertThrowsError(try SSHKeyDraft.imported(String(repeating: "x", count: 65_537), password: nil, client: client))
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "public-ssh-encrypted", withExtension: "pem"))
        let fixture = try String(contentsOf: url, encoding: .utf8)
        XCTAssertThrowsError(try SSHKeyDraft.imported(fixture, password: nil, client: client)) { error in
            XCTAssertEqual(error.localizedDescription, "Enter this private key's passphrase.")
        }
        XCTAssertThrowsError(try SSHKeyDraft.imported(fixture, password: "incorrect", client: client)) { error in
            XCTAssertEqual(error.localizedDescription, "That passphrase could not unlock the private key.")
        }
        let decrypted = try SSHKeyDraft.imported(fixture, password: "password", client: client)
        XCTAssertTrue(decrypted.publicKey.hasPrefix("ssh-ed25519 "))
    }

    func testLegacySSHKeyUpgradesThroughSDKWithoutChangingKey() async throws {
        let client = try await client()
        let key = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        // Folder names use the user key in the official SDK. Use that API only
        // to construct a public fixture matching pre-item-key SSH encryption.
        func legacyString(_ value: String) throws -> String {
            try client.vault().folders().encrypt(folder: FolderView(id: nil, name: value, revisionDate: .now)).name
        }
        var object: [String: Any] = ["id": UUID().uuidString, "type": 5, "key": NSNull(),
            "revisionDate": "2026-10-11T00:00:00Z", "name": try legacyString("Legacy fixture"),
            "notes": try legacyString("Legacy notes"), "favorite": true, "fields": [], "attachments": [],
            "sshKey": ["privateKey": try legacyString(key.privateKey), "publicKey": try legacyString(key.publicKey),
                       "keyFingerprint": try legacyString(key.fingerprint)]]
        let raw = try JSONSerialization.data(withJSONObject: object)
        let payload = try await SSHKeyDraft.payload(raw: raw, draft: SSHKeyDraft(name: "Renamed legacy", notes: "Legacy notes"), client: client)
        let checked = try await SSHKeyDraft.verify(saved: payload, payload: payload, client: client)
        XCTAssertNotNil(checked.key)
        let view = try await client.vault().ciphers().decrypt(cipher: checked.sdkValue())
        XCTAssertEqual(view.sshKey, key)
        XCTAssertEqual(view.notes, "Legacy notes")
        XCTAssertTrue(view.favorite)
        object["unknownEncryptedField"] = "opaque"
        do {
            _ = try await SSHKeyDraft.payload(raw: JSONSerialization.data(withJSONObject: object), draft: SSHKeyDraft(name: "Changed"), client: client)
            XCTFail("Unknown legacy encrypted content must not be silently migrated")
        } catch {}
    }

    func testSharedAndDeletedSSHItemsCannotBeEdited() async throws {
        let client = try await client()
        let key = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let raw = try await SSHKeyDraft.payload(raw: nil, draft: SSHKeyDraft(name: "Fixture", replacement: key), client: client)
        for change in [["organizationId": UUID().uuidString], ["deletedDate": "2026-10-11T00:00:00Z"]] {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            for (key, value) in change { object[key] = value }
            do {
                _ = try await SSHKeyDraft.payload(raw: JSONSerialization.data(withJSONObject: object), draft: SSHKeyDraft(name: "Changed"), client: client)
                XCTFail("Restricted item must be rejected")
            } catch {}
        }
    }

    func testLoginLaunchIsDistinguishedFromOrdinaryOpen() {
        func event() -> NSAppleEventDescriptor {
            NSAppleEventDescriptor(eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEOpenApplication),
                targetDescriptor: nil, returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID))
        }
        let ordinary = event()
        XCTAssertFalse(MacLaunchAtLogin.isLoginLaunch(ordinary))
        let login = event()
        login.setParam(NSAppleEventDescriptor(enumCode: OSType(keyAELaunchedAsLogInItem)), forKeyword: AEKeyword(keyAEPropData))
        XCTAssertTrue(MacLaunchAtLogin.isLoginLaunch(login))
        XCTAssertFalse(MacLaunchAtLogin.isLoginLaunch(nil))
    }
}
