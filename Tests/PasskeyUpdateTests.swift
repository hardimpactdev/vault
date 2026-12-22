import XCTest
import CryptoKit
import AuthenticationServices
import DesignKit
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault

@MainActor final class PasskeyUpdateTests: XCTestCase {
    private let itemID = "00000000-0000-0000-0000-000000000091"
    private let revision = "2026-10-12T00:00:00Z"
    private var sdk: Client!
    private var raw: Data!
    private var directory: URL!
    private var recovery: VaultWriteRecovery!
    private var session: VaultSession?
    private var disk: EncryptedVault?
    private var writes = 0
    private var puts = 0
    private var onPut: (() throws -> Void)?
    private var staleSync = false
    private var stalePreflight = false
    private var lostResponse = false
    private var tamperResponse = false
    private var lockOnWrite = false
    private var failPersistence = false
    private let request = PasskeyRegistrationRequest(rpID: "example.com", userName: "public-passkey-user",
        userHandle: Data("public-account".utf8), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])

    override func setUp() async throws {
        sdk = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        sdk.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await sdk.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(password: TEST_PASSWORD,
                masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        var draft = LoginDraft(); draft.name = "Public preserved login"; draft.username = "different-login-username"
        draft.password = "public-preserved-password"; draft.notes = "public-preserved-notes"; draft.websites = "https://example.com"
        draft.totp = "JBSWY3DPEHPK3PXP"; draft.properties = EntryProperties()
        draft.properties?.fields = [CustomFieldDraft(name: "Public custom field", value: "public-preserved-field")]
        var object = try object(await LoginDraft.payload(raw: nil, draft: draft, client: sdk))
        object["id"] = itemID; object["revisionDate"] = revision; object["favorite"] = true
        object["folderId"] = "00000000-0000-0000-0000-000000000092"
        object["opaqueFutureData"] = object["name"]
        object["attachments"] = [["id": "public-attachment", "fileName": object["name"]!, "size": "10", "url": "https://example.com/public-file"]]
        object["passwordHistory"] = [["password": (object["login"] as! [String: Any])["password"]!, "lastUsedDate": revision]]
        raw = try data(object)
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        recovery = VaultWriteRecovery(directory: directory)
    }
    override func tearDown() async throws {
        session?.lock(); session = nil; PasskeyUpdateProtocol.handler = nil
        sdk = nil; try FileManager.default.removeItem(at: directory)
    }
    private func object(_ raw: Data) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any]) }
    private func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
    private func legacyLogin(id: String = "00000000-0000-0000-0000-000000000091",
                             name: String = "Public older login", website: String = "https://example.com") throws -> [String: Any] {
        func encrypt(_ value: String) throws -> String {
            try sdk.vault().folders().encrypt(folder: FolderView(id: nil, name: value, revisionDate: .now)).name
        }
        return ["id": id, "type": 1, "revisionDate": revision,
            "name": try encrypt(name), "notes": try encrypt("Public legacy notes"),
            "favorite": true, "folderId": "00000000-0000-0000-0000-000000000092",
            "login": ["username": try encrypt("public.alex@example.com"), "password": try encrypt("public legacy password"),
                "totp": try encrypt("JBSWY3DPEHPK3PXP"), "uris": [["uri": try encrypt(website), "match": 1]]],
            "fields": [["name": try encrypt("Recovery"), "value": try encrypt("public recovery value"), "type": 1]],
            "passwordHistory": [["password": try encrypt("public old password"), "lastUsedDate": "2024-05-31T11:20:58.456Z"]]]
    }
    private func cache(_ raw: Data) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object(raw)]]), syncedAt: .now)
    }
    private func keys(_ raw: Data) async throws -> [VaultPasskey] {
        try await Passkeys.read(client: sdk, cache: cache(raw), request: PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: []), registrationCheck: true)
    }
    private func assertPreserved(before: Data, after: Data) throws {
        let old = try object(before); let new = try object(after)
        for (key, value) in old where key != "login" && key != "lastKnownRevisionDate" {
            XCTAssertTrue(NSDictionary(dictionary: [key: value]).isEqual(to: [key: new[key] as Any]), "Changed \(key)")
        }
        let oldLogin = old["login"] as! [String: Any], newLogin = new["login"] as! [String: Any]
        for (key, value) in oldLogin where key != "fido2Credentials" {
            XCTAssertTrue(NSDictionary(dictionary: [key: value]).isEqual(to: [key: newLogin[key] as Any]), "Changed login.\(key)")
        }
    }
    func testSDKRequiresFreshVerificationForBothPasskeyOperations() async throws {
        for preference in [PasskeyVerification.discouraged, .preferred, .required] {
            for fresh in [false, true] {
                var registration = request
                registration.verification = preference
                registration.freshlyVerified = fresh
                let denied = preference == .required && !fresh
                let expected: UInt8 = fresh ? 0x05 : 0x01
                let created: PreparedPasskey
                do {
                    created = try await PasskeyRegistration.prepare(client: sdk, request: registration, existing: [], authorized: { true })
                    XCTAssertFalse(denied)
                    XCTAssertEqual(created.result.authenticatorData[32] & 5, expected, preference.rawValue)
                } catch {
                    guard denied else { throw error }
                    created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { true })
                }
                let keys = try await keys(created.payload)
                let selected = try XCTUnwrap(keys.first)
                let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
                    allowedIDs: [selected.info.credentialId], verification: preference, freshlyVerified: fresh)
                do {
                    let result = try await Passkeys.assert(client: sdk, selected: selected, request: assertion, stillAuthorized: { true })
                    XCTAssertFalse(denied)
                    XCTAssertEqual(result.authenticatorData[32] & 5, expected, preference.rawValue)
                } catch { if !denied { throw error } }
            }
        }
    }

    func testRegistrationCredentialFilterTreatsEmptyIDsAsUnrestricted() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let existing = try await keys(created.payload)
        let key = try XCTUnwrap(existing.first)
        let callback = RegistrationCallbacks(view: key.cipher, existing: existing, authorized: { true })
        let filters: [[Data]?] = [nil, [], [key.info.credentialId]]
        for ids in filters {
            let found = try await callback.findCredentials(ids: ids, ripId: request.rpID, userHandle: request.userHandle)
            XCTAssertEqual(found.count, 1)
        }
        let wrongID = try await callback.findCredentials(ids: [Data([99])], ripId: request.rpID, userHandle: request.userHandle)
        let wrongRP = try await callback.findCredentials(ids: [], ripId: "wrong.example", userHandle: nil)
        let wrongUser = try await callback.findCredentials(ids: [], ripId: request.rpID, userHandle: Data([99]))
        XCTAssertTrue(wrongID.isEmpty); XCTAssertTrue(wrongRP.isEmpty); XCTAssertTrue(wrongUser.isEmpty)
        let locked = RegistrationCallbacks(view: key.cipher, existing: existing, authorized: { false })
        do { _ = try await locked.findCredentials(ids: [], ripId: request.rpID, userHandle: nil); XCTFail("Locked callback must reject access") } catch {}
    }

    /// Public login and passkey generated by the pinned macOS web SDK.
    /// iOS uses the upstream iOS SDK binary, so verify the encrypted wire format across both.
    func testDesktopBrowserPasskeyCanBeReadAndUsedOnThisPlatform() async throws {
        let fixture = try XCTUnwrap(Data(base64Encoded: "eyJlbmNyeXB0ZWRCeUtleUlkIjoiYTYxNWEzYzkxODkyNDQ2OGQ1ZDQwYmQ1NDMyZGM5MTkiLCJyZXZpc2lvbkRhdGUiOiIyMDI2LTEwLTEyVDAyOjAwOjAwWiIsIm5vdGVzIjoiMi5pZGpcL1ZXWXVUM3d2b3JqU3FTZjdyZz09fHVERHBFUWNsbk8wK3VaTDJWc2s0bjdNREN5N0NnNXlPRVd5aFc0eFd4RjQ9fENMdnNPbGZRa3ZmNFVwU1dZNUs5Q0Z4OUdmZ3gwek54M1cwczVLQmg5alk9IiwibGFzdEtub3duUmV2aXNpb25EYXRlIjoiMjAyNi0xMC0xMlQwMDowMDowMFoiLCJmaWVsZHMiOlt7InZhbHVlIjoiMi4xU09OZGdlalROZFIwQThaeDdBQnp3PT18ZmkwdENGcitqNHlVM2M3QWxJUDBwdnlrMGc1aGw2ZFwvcWhEVHF2Q21KMm89fHVqUXJsZnNwMVczYXVxNWZXQjZCZ3dQVUtUZkE1ZXNDK1kyRnhmTFNVM1U9IiwidHlwZSI6MSwibmFtZSI6IjIuWk5KUGNPakkzY0FVNFpXYUI3RmhmZz09fFZVN2VMM01zdzBJSVFzMTZCd01NXC9nPT18cHlJRkhPZGV6RENUVFJvbmFKNE9rdWJQZlwvNjVIQ2FtSHVZaU1VMFNFMms9IiwibGlua2VkSWQiOm51bGx9XSwiZW5jcnlwdGVkRm9yIjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAxIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwOTEiLCJmYXZvcml0ZSI6dHJ1ZSwibmFtZSI6IjIuWDR4WU5UT2RWZEgwZFdiblUrVDludz09fGFDa2JJU2N6d1p4SkRNXC82bml6SHI0bmtSVVpJT2VOVGpNenZ0aHNGZ3NnPXxReGFBQlwvc1I1d0VrOVJDNEx2aUhKcEVGQVBZN1E0TGF1OXk1ZjRyZ3ZjQT0iLCJrZXkiOiIyLlZ3a25WdE1MSUdlV2N0SlwvUkFmMnlnPT18TlJ2dGcxN2VBaVVjYmpcLzBjUHVFMUFYR05PTEcxNWlXWWF3QVJKQnB3ZVdHQXFjaWs3SUg1QzY4SWpFNzFGemxHMGFoSVpBV1wvcjlKY1dHMFwvZTIxVFN2eHVDOUNyUVJHUm5XODVNMUp0SFU9fFwvbng0NVFEOVFNcTd5TURSTEtJbEJYb1IyZlg2S05idGRBUmZhQndSZk0wPSIsImZvbGRlcklkIjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDkyIiwibG9naW4iOnsidXNlcm5hbWUiOiIyLjJLN1JjK3Z2YUZ2M0cwM1hDQ0JXeEE9PXw4VERUZGFxTlk3UkVaUkVla01Jd0M1bUZCdTRyT240Y3R1YXhoNHJXemxNPXxhOEU1VzQ5OUw2T1RySzdZaTNHTGtqdEJIdDd2RW9sYjVBUDBYTHJvRThFPSIsInVyaXMiOlt7InVyaSI6IjIudlJpdmRQVnNUakJoRGJNc3J6SGVodz09fHV1UGk1eHllMkxEWFE5TjNvd205RVFEM3pUTFpUVFdFcjRCcXhWZzZ3Q289fG9VbUVlbVNvM3gycHdQWHM0S3VkcW91STZjZmI0czFBVEhRT1N6ekY1eDg9IiwibWF0Y2giOjEsInVyaUNoZWNrc3VtIjoiMi5XOU9xQzYrQTVWSlN4UGdKM1wvb3VzQT09fDFlRGxiS2FhZDRmVldzNWpoZ2J0SU44SGJEWHVPdHlWY29zYmJ2NUdDWVJ3V1pcLzlVdWdtanhJS0s1UXVTNm9mfDg1SFVIWTJKWFRiZlU2dXlDOHBvMlFqSXozMEZIVXJXWEpBUHNLU1wvWkNRPSJ9XSwicGFzc3dvcmQiOiIyLlFLOUpcL0p6dEtGTWdcL0lsb2NYVFhuUT09fHBqbWZ3djhWc09EMjRCQXk1ZjFqWUhmSjQ4Tk5NNFN5UmNmKzFnMG5kQ0U9fDZPTG5vTEZ4TDRoMWROXC9Cd3Zjbm5KN3lTV2FTWW8yeFNBRzAwZmExZFdrPSIsImZpZG8yQ3JlZGVudGlhbHMiOlt7InVzZXJIYW5kbGUiOiIyLmhMNXdoY0E2aXU4OHJkeWtlem1ZV0E9PXx4WWVhSDhYV1RzMXNVVE5ZVU1nZWRqeThLTU1kKzNRWDBRSmsxUGVOWHA4PXxFSmVTVG5pbDZsc3ZhRlpRdUZUSTNrcTVqaE51SFZwSzZjTXhpcUVDakpFPSIsImtleVZhbHVlIjoiMi5mbnhZakM0T24wODAzSk96eTFJYTVBPT18T2pFalhMYkZQZjV4SEpwWXNHdHQzRWt0UHhuZHJ2WjJMS2RVaUVYTDJwRFJUNUV6bUVqTUQxN2tuSkxoVnhiZ1ZicERLNUlZcitrcERJSGtwdXBuMFMwVnpZUnhMb1c5XC9kbG5rVFp3RWhsakRJMkFyUjFTZXJMVVFHaXlDMlNmTVJTRU1YWWZiYTN2VzYzQ29la3VJTXdwR1Ryc291TnJicDFqczVtOUIySkIzcGdPZU8wXC92NWR0TTI2dFZEZUdsVUUzYmlyR0JSMEJiQ2h0ZHBJV1cyV3dyQ01MMWhsTnY4QjA1ZjBidk9Na2JjWElreDhKWmh0dU9kXC9FZzBUa3xjT0tLa0hUcEhUWVNmcnFvbEVqelQwVmxhbHV1c1FmN0tpcXNyanhpNkk0PSIsImRpc2NvdmVyYWJsZSI6IjIuWDNyN3ptRzlWNmpFeWpHcFZDaG55UT09fHNTWXNLeFlWMFZUeE1PN1JLS1p6dVE9PXxmOEwxUzhJY2Nic0xUNDhxWFhYbEc5RDdkWHVZZUJXWHZvZWhselZLSE9JPSIsInJwSWQiOiIyLks3OXF1VFJKQ2djeGNhQjhJVG9HeGc9PXx0OHl2Y3ZhMm4wbDlRbXdhVTR0a2VnPT18WHlUZ0I4YWV2UE51RGJ5SWFxQjdWSWZKamgzTGFYNHY4OE5nMm1Pcmk0UT0iLCJycE5hbWUiOiIyLjBrYXFiZU9VTFBTQlNXVzdqSDRLMFE9PXw0YU0yYyt1VGlFRVpnTVdZOUVSWVB3PT18d3RwT08yUVpPV01zUHp3ZDA0OEpIbnpNMW0zUHdVKzRMcStpWEI1TUdKRT0iLCJ1c2VyRGlzcGxheU5hbWUiOiIyLklXSnB2NFl4aHJ6T014SGFGSXNKYXc9PXxGRCtQN0c2ZjdcL3RCQkxuYlRFUmJ5dz09fDNwdDNOdDNIcmhkb0pXZUVybFd0cG85cGpITWxXeU9XMURcL2Joa2RNdFk0PSIsImtleUFsZ29yaXRobSI6IjIuUTUwMDl0Mk94WnBcL05wR0VDVjJQSXc9PXxGRXRXMTFWZlhRaFBaajJDT3dTTXFnPT18UWl4RVI2ZzFVdGx4b2xoTFRrYjJpVUVUTnpRNGJ0VWw0MXJ5RUpHeTJ5QT0iLCJ1c2VyTmFtZSI6IjIucXlxeWFLdlpXOFFMNDc3Qzk1YUtPZz09fERlYXllXC83b1JxQXU1eUtmQTVJZFwvbUZ4V3l0ejd1cE5cLytpb0NJcGtUYWc9fG1xNWJSOTA5Tm8zcFcwVTVBMWtMRUhuSG4ycmptd3F4UHQrSklXcjBiRnM9Iiwia2V5VHlwZSI6IjIuM1hPT2diWjBGMXV0UVdQSHB6RGt5QT09fGViSTA0M2xTcUgzQnJVNmpXV3hvUkE9PXx1VmJmV2VtZyt2ZEhoUmtETlwvMnJyYTIxVFhDdVwvY0w1eHBsaWp1ZE51SDA9IiwiY3JlZGVudGlhbElkIjoiMi5wVGRoQkVWOEkwc3ptTVpPOVVmUm1nPT18dTFVU2tWT0JHMFZ5aTJOY0lxNVR0QmZtbVgxXC9XNjNXaWRHSk5jMXlnSmdNZkxDV2srVkhWMlVDNmkxVVZjYmt8V0xFemtJeHVBRDhRRGVWNTNERENPOFB3VlpLZWFtQTdpa3g5NFR1eGR4VT0iLCJrZXlDdXJ2ZSI6IjIuTUp5dGg5ZEg4elZBTnR2Wmpkc01ldz09fEpPV0htZnEzXC94ZHBcL3lnSlV0cWNZdz09fHlYaTloeE5hU2t6ZGRrNzhcL0JZXC8ydWUwRG9JbVwvUlI3eGdmemtBUk1YekE9IiwiY3JlYXRpb25EYXRlIjoiMjAyNi0xMC0xN1QwNzo1MjoxOFoiLCJjb3VudGVyIjoiMi5lNXEzRWRaa1ArTmRrN3ZhMWk4ekxnPT18NFYxSzI1S3B3ODA1dFJYTkp3UklxZz09fEVQdkg0RjBMdlI1MTRoa3c1bTRCRFhSOE05YmJvNjF1TFppQUZTMVhcL2hBPSJ9XSwidG90cCI6IjIudWQ1aEVRTndQT0l4SVN2UWRJOTJwZz09fDBJV1VuZGdTMmxtUGl6ZnhMNCs1YkNOUXR1QXZrOTJObkF6SWM2R1JZdGc9fE9HYTFaWEtNcmpaUnJkNlZuUEFwWDEyM0dvQVBvU00xaUozcjMxeUFFemM9In0sInR5cGUiOjEsInBhc3N3b3JkSGlzdG9yeSI6W3sibGFzdFVzZWREYXRlIjoiMjAyNC0wNS0zMVQxMToyMDo1OC40NTZaIiwicGFzc3dvcmQiOiIyLnFFV210S0I2Q25ZbjlnU0dOZHB6WFE9PXxKUEFkS1hHTzIzTngzUnVjK0lldGp2cnNFY0NZWnZkYnNVZmlBWXVVZXRzPXx5ZWQ3azljTGEycmpGUmlpaGpReXVmcWhcL0N1Y0hVSENPZnN2czlPWHFIVT0ifV19"))
        let candidates = try await keys(fixture)
        XCTAssertEqual(candidates.count, 1)
        let credential = try XCTUnwrap(candidates.first)
        XCTAssertEqual(credential.info.rpId, request.rpID)
        XCTAssertEqual(credential.info.userHandle, request.userHandle)
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [credential.info.credentialId])
        let signed = try await Passkeys.assert(client: sdk, selected: credential, request: assertion,
            stillAuthorized: { true })
        XCTAssertEqual(signed.credentialId, credential.info.credentialId)
        XCTAssertFalse(signed.signature.isEmpty)
    }

    func testSDKAppendsPasskeysPreservingEveryOtherEncryptedField() async throws {
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        try assertPreserved(before: raw, after: added.payload)
        let existing = try await keys(added.payload)
        XCTAssertEqual(existing.count, 1)
        let replaced = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: existing, target: PasskeySaveTarget(raw: added.payload), authorized: { true })
        try assertPreserved(before: added.payload, after: replaced.payload)
        XCTAssertNotEqual(added.result.credentialId, replaced.result.credentialId)
        let newKeys = try await keys(replaced.payload)
        XCTAssertEqual(newKeys.count, 2)
        XCTAssertEqual(Set(newKeys.map { $0.info.credentialId }), Set([added.result.credentialId, replaced.result.credentialId]))
        let signed = try await Passkeys.assert(client: sdk, selected: try XCTUnwrap(newKeys.first { $0.info.credentialId == replaced.result.credentialId }), request: PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [replaced.result.credentialId]), stillAuthorized: { true })
        XCTAssertFalse(signed.signature.isEmpty)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: replaced.payload)
        let view = try await sdk.vault().ciphers().decrypt(cipher: cipher.sdkValue(includeHistory: true))
        XCTAssertEqual(view.login?.username, "different-login-username"); XCTAssertEqual(view.login?.password, "public-preserved-password")
        XCTAssertEqual(view.login?.totp, "JBSWY3DPEHPK3PXP"); XCTAssertEqual(view.notes, "public-preserved-notes")
        XCTAssertEqual(view.fields?.first?.value, "public-preserved-field"); XCTAssertEqual(view.passwordHistory?.count, 1)
        XCTAssertFalse(String(decoding: replaced.payload, as: UTF8.self).contains("public-preserved-password"))
    }
    func testAppendHonorsWebsiteExclusionsAcrossEntries() async throws {
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let existing = try await keys(added.payload)
        let excluded = PasskeyRegistrationRequest(rpID: request.rpID, userName: request.userName, userHandle: request.userHandle,
            clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [added.result.credentialId])
        do {
            _ = try await PasskeyRegistration.prepare(client: sdk, request: excluded, existing: existing, target: PasskeySaveTarget(raw: added.payload), authorized: { true })
            XCTFail("Consent cannot override exclusions")
        } catch {}
        // Same account can keep multiple independently registered credentials.
        let separate = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: existing, authorized: { true })
        XCTAssertNotEqual(separate.result.credentialId, added.result.credentialId)
    }
    func testRestrictedTargetsAndTamperedResponseAreRejected() async throws {
        for (key, value) in [("organizationId", UUID().uuidString as Any), ("deletedDate", revision), ("archivedDate", revision), ("reprompt", 1), ("viewPassword", false), ("edit", false), ("key", NSNull()), ("partialData", "opaque")] {
            var modified = try object(raw); modified[key] = value
            XCTAssertThrowsError(try PasskeyRegistration.validateTarget(data(modified)), key)
        }
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        var dropped = try object(added.payload); dropped.removeValue(forKey: "notes")
        XCTAssertThrowsError(try EntryProperties.verify(saved: data(dropped), payload: added.payload))
    }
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
        await vault.unlock(password: TEST_PASSWORD)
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
        await vault.unlock(password: TEST_PASSWORD)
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

    #if os(macOS)
    func testNoninteractiveMacAutoFillRequiresInteractionAndRequiredUVBypassesDesktop() {
        XCTAssertEqual(NativePasskeyPolicy.withoutInteraction.code, .userInteractionRequired)
        XCTAssertEqual(PasskeyVerification(.required), .required)
        XCTAssertEqual(PasskeyVerification(.preferred), .preferred)
        XCTAssertEqual(PasskeyVerification(.discouraged), .discouraged)
        XCTAssertTrue(NativePasskeyPolicy.canUseDesktop(.preferred))
        XCTAssertTrue(NativePasskeyPolicy.canUseDesktop(.discouraged))
        XCTAssertFalse(NativePasskeyPolicy.canUseDesktop(.required))
        for creating in [false, true] {
            let ceremony = NativePasskeyCeremony(creating: creating, rpID: request.rpID,
                clientDataHash: request.clientDataHash, userHandle: request.userHandle,
                algorithms: [-7], verification: .required)
            XCTAssertThrowsError(try ceremony.validate())
        }
    }

    func testNativeProviderReusesUnlockedSessionAndRevokesOffersOnLock() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = created.payload
        let vault = try await openSession()
        let broker = NativePasskeyProviderBroker(vault: vault)
        let ceremony = NativePasskeyCeremony(creating: false, rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [created.result.credentialId], userHandle: request.userHandle)
        let listed = await broker.handle(.init(ceremony: ceremony))
        XCTAssertEqual(listed.status, "ready")
        let candidate = try XCTUnwrap(listed.candidates?.first)
        let offered = vault.accessRevision
        let refreshed = await vault.sync()
        XCTAssertEqual(refreshed, .adopted)
        XCTAssertEqual(vault.accessRevision, offered)
        let signed = await broker.handle(.init(ceremony: ceremony, token: listed.token, selectedID: candidate.id, completing: true))
        XCTAssertEqual(signed.status, "ok")
        XCTAssertEqual(signed.credentialID, created.result.credentialId)
        XCTAssertEqual(try XCTUnwrap(signed.authenticatorData)[32] & 5, 1)
        let replay = await broker.handle(.init(ceremony: ceremony, token: listed.token, selectedID: candidate.id, completing: true))
        XCTAssertEqual(replay.status, "error")
        let pending = await broker.handle(.init(ceremony: ceremony))
        let authorized = try vault.passkeySessionAuthorization()
        let beforeLock = await authorized()
        XCTAssertTrue(beforeLock)
        vault.lock()
        let locked = await authorized()
        XCTAssertFalse(locked)
        let afterLock = await broker.handle(.init(ceremony: ceremony, token: pending.token, selectedID: candidate.id, completing: true))
        XCTAssertEqual(afterLock.status, "locked")
    }

    func testNativeRegistrationAuthenticatesThroughChromeWithGitHubShape() async throws {
        // The user registered with Apple's provider, then signed through Chrome.
        let hash = Data(repeating: 9, count: 32)
        let github = PasskeyRegistrationRequest(rpID: "github.com", userName: "public-github-user",
            userHandle: Data("12345678".utf8), clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [], freshlyVerified: true)
        let registration = try await PasskeyRegistration.prepare(client: sdk, request: github, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let challenge = BrowserPasskeyRequest.encode(hash)
        let allowedID = BrowserPasskeyRequest.encode(registration.result.credentialId)
        let assertion = try BrowserPasskeyRequest(url: "https://github.com/sessions/two-factor/webauthn",
            json: #"{"publicKey":{"rpId":"github.com","challenge":"\#(challenge)","allowCredentials":[{"type":"public-key","id":"\#(allowedID)"}],"userVerification":"required"}}"#, creating: false)
        let keys = try await Passkeys.read(client: sdk, cache: cache(registration.payload), request: assertion.selection, requireHash: false)
        let wire = try await assertion.assert(client: sdk, selected: XCTUnwrap(keys.first), freshlyVerified: true, authorized: { true })
        let result = try object(Data(wire.utf8))
        let body = try XCTUnwrap(result["response"] as? [String: Any])
        func bytes(_ name: String) throws -> Data { try XCTUnwrap(BrowserPasskeyRequest.decode(XCTUnwrap(body[name] as? String))) }
        let clientData = try bytes("clientDataJSON")
        let publicKeyBytes = [UInt8](registration.result.authenticatorData)
        let length = Int(publicKeyBytes[53]) * 256 + Int(publicKeyBytes[54])
        let cose = Array(publicKeyBytes.dropFirst(55 + length))
        XCTAssertEqual(cose.count, 77)
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data([4] + cose[10..<42] + cose[45..<77]))
        let authData = try bytes("authenticatorData")
        let signature = try P256.Signing.ECDSASignature(derRepresentation: bytes("signature"))
        XCTAssertTrue(publicKey.isValidSignature(signature, for: authData + Data(SHA256.hash(data: clientData))))
        XCTAssertEqual(authData.prefix(32), Data(SHA256.hash(data: Data("github.com".utf8))))
        XCTAssertEqual(authData[32] & 0x1d, registration.result.authenticatorData[32] & 0x1d)
        XCTAssertEqual(try bytes("userHandle"), github.userHandle)
        let clientObject = try object(clientData)
        XCTAssertEqual(clientObject["origin"] as? String, "https://github.com")
        XCTAssertEqual(clientObject["type"] as? String, "webauthn.get")
        XCTAssertEqual(clientObject["challenge"] as? String, challenge)
        XCTAssertEqual(result["id"] as? String, allowedID)
    }

    func testNativeProviderRejectsChangedChallengeExpiredOfferAndUnlistedDestination() async throws {
        let vault = try await openSession()
        let broker = NativePasskeyProviderBroker(vault: vault)
        let ceremony = NativePasskeyCeremony(creating: true, rpID: request.rpID, clientDataHash: request.clientDataHash,
            userHandle: request.userHandle, userName: request.userName, algorithms: [-7])
        let now = Date()
        let original = await broker.handle(.init(ceremony: ceremony), now: now)
        var changed = ceremony
        changed = .init(creating: true, rpID: ceremony.rpID, clientDataHash: Data(repeating: 8, count: 32),
            userHandle: ceremony.userHandle, userName: ceremony.userName, algorithms: [-7])
        let wrong = await broker.handle(.init(ceremony: changed, token: original.token, completing: true), now: now)
        XCTAssertEqual(wrong.status, "error")
        let expiring = await broker.handle(.init(ceremony: ceremony), now: now)
        let expired = await broker.handle(.init(ceremony: ceremony, token: expiring.token, completing: true), now: now.addingTimeInterval(121))
        XCTAssertEqual(expired.status, "error")
        let offered = await broker.handle(.init(ceremony: ceremony))
        let unlisted = await broker.handle(.init(ceremony: ceremony, token: offered.token,
            choice: .init(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: UUID().uuidString, revisionDate: revision)), completing: true))
        XCTAssertEqual(unlisted.status, "error")
        XCTAssertEqual(puts, 0)
        let selected = await broker.handle(.init(ceremony: ceremony))
        let destination = try XCTUnwrap(selected.destinations?.first)
        let saved = await broker.handle(.init(ceremony: ceremony, token: selected.token,
            choice: destination.choice, completing: true))
        XCTAssertEqual(saved.status, "ok")
        XCTAssertEqual(puts, 1)
        XCTAssertEqual(vault.items.count, 1)
    }

    func testNativeProviderCannotSaveToVisibleReadOnlyDestination() async throws {
        var record = try object(raw)
        record["edit"] = false
        raw = try data(record)
        let vault = try await openSession()
        let broker = NativePasskeyProviderBroker(vault: vault)
        let ceremony = NativePasskeyCeremony(creating: true, rpID: request.rpID, clientDataHash: request.clientDataHash,
            userHandle: request.userHandle, userName: request.userName, algorithms: [-7])
        let offered = await broker.handle(.init(ceremony: ceremony))
        let destination = try XCTUnwrap(offered.destinations?.first)
        XCTAssertFalse(destination.canSave)
        XCTAssertNotNil(destination.unavailableReason)
        XCTAssertNil(PasskeyDestination.suggestedID(in: offered.destinations ?? []))
        let blocked = await broker.handle(.init(ceremony: ceremony, token: offered.token,
            choice: destination.choice, completing: true))
        XCTAssertEqual(blocked.status, "error")
        XCTAssertEqual(puts, 0)
    }

    func testBrowserAssertionReloadsCredentialAndRejectsChangedOffers() async throws {
        let original = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        let replacement = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        let web = try BrowserPasskeyRequest(url: "https://example.com/login", json:
            #"{"publicKey":{"rpId":"example.com","challenge":"\#(BrowserPasskeyRequest.encode(request.clientDataHash))"}}"#, creating: false)
        raw = original.payload
        let vault = try await openSession()
        for change in ["unchanged", "remove", "replace", "archive", "reprompt", "revision"] {
            disk = try cache(original.payload)
            let offered = try await vault.browserPasskeys(web)
            let selected = try XCTUnwrap(offered.keys.first)
            let revision = offered.revision
            var cipher = try object(original.payload)
            switch change {
            case "remove":
                let current = try XCTUnwrap(disk)
                var root = try object(current.sync)
                root["ciphers"] = []
                disk = EncryptedVault(version: current.version, server: current.server, email: current.email,
                    kdf: current.kdf, encryptedKey: current.encryptedKey, encryptedPrivateKey: current.encryptedPrivateKey,
                    sync: try data(root), syncedAt: .now)
            case "replace": cipher = try object(replacement.payload)
            case "archive": cipher["archivedDate"] = "2026-10-12T01:00:00Z"
            case "reprompt": cipher["reprompt"] = 1
            case "revision": cipher["revisionDate"] = "2026-10-12T02:00:00Z"
            default: break
            }
            if change != "unchanged", change != "remove" { disk = try cache(data(cipher)) }
            do {
                _ = try await vault.assertBrowserPasskey(web, selected: selected, revision: revision,
                                                          freshlyVerified: true, verified: { true })
                XCTAssertTrue(["unchanged", "revision"].contains(change), change)
            } catch {
                XCTAssertFalse(["unchanged", "revision"].contains(change), "\(change): \(error)")
            }
        }
    }

    func testLocalPasskeyOutcomeBridgeIsPrivateAndDeduplicatesProxyDelivery() async throws {
        let vault = try await openSession()
        let history = AccessHistory(defaults: nil)
        let bridge = NativePasskeySessionBridge(vault: vault, history: history)
        for operation in [NativePasskeyMessage.Operation.assertion, .registration] {
            for result in [NativePasskeyMessage.Outcome.allowed, .failed, .cancelled] {
                let id = UUID()
                let message = NativePasskeyMessage.outcome(id: id, operation: operation, result: result)
                let wire = try JSONEncoder().encode(message)
                let decoded = try JSONDecoder().decode(NativePasskeyMessage.self, from: wire)
                let response = await bridge.handle(decoded)
                XCTAssertEqual(response.value.id, id.uuidString)
                XCTAssertEqual(response.value.status, "ok")
                _ = await bridge.handle(decoded)
                XCTAssertEqual(history.entries.first?.client, .autofill)
                XCTAssertEqual(history.entries.first?.operation, operation == .assertion ? .passkeySignIn : .passkeyCreate)
                XCTAssertEqual(history.entries.first?.outcome.rawValue, result.rawValue)
                let encoded = try JSONEncoder().encode(history.entries)
                XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains(id.uuidString))
                for value in [request.rpID, request.userName, request.clientDataHash.base64EncodedString(), TEST_EMAIL, TEST_PASSWORD] {
                    XCTAssertNil(wire.range(of: Data(value.utf8)))
                    XCTAssertNil(encoded.range(of: Data(value.utf8)))
                }
            }
        }
        XCTAssertEqual(history.entries.count, 6)
        let id = UUID()
        let ceremony = NativePasskeyCeremony(creating: false, rpID: request.rpID, clientDataHash: request.clientDataHash)
        let response = await bridge.handle(.request(.init(id: id.uuidString, ceremony: ceremony, completing: true)))
        response.completed(true)
        _ = await bridge.handle(.outcome(id: id, operation: .assertion, result: .failed))
        XCTAssertEqual(history.entries.count, 7)
        XCTAssertEqual(history.entries.first?.outcome, .failed)
    }

    func testChromeRefreshesNewNativeRegistrationWithoutAnotherUnlockOrNetworkSync() async throws {
        let vault = try await openSession()
        let before = try XCTUnwrap(vault.cache)
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        disk = try cache(created.payload)
        let assertion = try BrowserPasskeyRequest(url: "https://example.com/login", json:
            #"{"publicKey":{"rpId":"example.com","challenge":"\#(BrowserPasskeyRequest.encode(request.clientDataHash))"}}"#, creating: false)
        let matches = try await vault.browserPasskeys(assertion).keys
        XCTAssertEqual(matches.map { $0.info.credentialId }, [created.result.credentialId])
        XCTAssertNotEqual(vault.cache?.sync, before.sync)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertEqual(writes, 0)
        XCTAssertEqual(puts, 0)
    }

    func testProviderCacheKeyChangeLocksAndRevokesSessionAuthorization() async throws {
        let vault = try await openSession()
        let authorized = try vault.passkeySessionAuthorization()
        let current = try XCTUnwrap(disk)
        var root = try object(current.sync)
        var profile = try XCTUnwrap(root["profile"] as? [String: Any])
        profile["key"] = "public-changed-account-key"; root["profile"] = profile
        disk = EncryptedVault(version: current.version, server: current.server, email: current.email, kdf: current.kdf,
            encryptedKey: current.encryptedKey, encryptedPrivateKey: current.encryptedPrivateKey,
            sync: try data(root), syncedAt: current.syncedAt.addingTimeInterval(1))
        do { try await vault.refreshProviderCache(); XCTFail("Changed account keys must lock") } catch {}
        XCTAssertFalse(vault.isUnlocked)
        let valid = await authorized(); XCTAssertFalse(valid)
        XCTAssertEqual(writes, 0)
    }

    func testProviderEnvelopeKeyChangeLocksEvenWhenSyncIsUnchanged() async throws {
        let vault = try await openSession()
        let authorized = try vault.passkeySessionAuthorization()
        let current = try XCTUnwrap(disk)
        disk = EncryptedVault(version: current.version, server: current.server, email: current.email, kdf: current.kdf,
            encryptedKey: "public-changed-envelope-key", encryptedPrivateKey: current.encryptedPrivateKey,
            sync: current.sync, syncedAt: current.syncedAt.addingTimeInterval(1))
        do { try await vault.refreshProviderCache(); XCTFail("Changed envelope keys must lock") } catch {}
        XCTAssertFalse(vault.isUnlocked)
        let valid = await authorized(); XCTAssertFalse(valid)
        XCTAssertEqual(writes, 0)
    }

    func testBrowserRegistrationUpgradesLegacyLoginBeforeAppending() async throws {
        raw = try data(legacyLogin())
        let before = try await sdk.vault().ciphers().decrypt(
            cipher: JSONDecoder().decode(EncryptedCipher.self, from: raw).sdkValue(includeHistory: true))
        let web = try BrowserPasskeyRequest(url: "https://example.com/settings", json: """
        {"publicKey":{"rp":{"id":"example.com","name":"Public"},"user":{"id":"\(BrowserPasskeyRequest.encode(request.userHandle))","name":"public-passkey-user","displayName":"Public"},"challenge":"\(BrowserPasskeyRequest.encode(request.clientDataHash))","pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"attestation":"none"}}
        """, creating: true)
        let vault = try await openSession()
        let result = await vault.registerPreparedPasskey(web.registration,
            choice: .init(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)),
            prepare: { client, existing, target, authorized in
                try await web.prepare(client: client, existing: existing, target: target, freshlyVerified: true, authorized: authorized)
            })
        XCTAssertNotNil(result, vault.error ?? "")
        guard let result else { return }
        XCTAssertNotNil(result.webResponse)
        XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1)
        let saved = try XCTUnwrap(disk?.response().ciphers.first)
        XCTAssertNotNil(saved.key)
        let after = try await sdk.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertEqual(after.name, before.name); XCTAssertEqual(after.notes, before.notes)
        XCTAssertEqual(after.login?.username, before.login?.username)
        XCTAssertEqual(after.login?.password, before.login?.password)
        XCTAssertEqual(after.login?.totp, before.login?.totp)
        XCTAssertEqual(after.login?.uris?.map(\.uri), before.login?.uris?.map(\.uri))
        XCTAssertEqual(after.fields, before.fields); XCTAssertEqual(after.passwordHistory, before.passwordHistory)
        XCTAssertEqual(saved.folderId, before.folderId); XCTAssertEqual(saved.favorite, before.favorite)
        let root = try object(XCTUnwrap(disk?.sync))
        let record = try XCTUnwrap((root["ciphers"] as? [[String: Any]])?.first)
        let credentials = try await keys(data(record))
        XCTAssertEqual(credentials.count, 1)
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [result.result.credentialId])
        _ = try await Passkeys.assert(client: sdk, selected: XCTUnwrap(credentials.first),
            request: assertion, stillAuthorized: { true })
        XCTAssertFalse(recovery.required)
    }

    func testBrowserSDKAppendProducesWebResponseAndPreservesLogin() async throws {
        let challenge = BrowserPasskeyRequest.encode(request.clientDataHash)
        let handle = BrowserPasskeyRequest.encode(request.userHandle)
        let json = """
        {"publicKey":{"rp":{"id":"example.com","name":"Public test"},"user":{"id":"\(handle)","name":"public-passkey-user","displayName":"Public"},"challenge":"\(challenge)","pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"attestation":"none"}}
        """
        let web = try BrowserPasskeyRequest(url: "https://example.com/settings", json: json, creating: true)
        let first = try await web.prepare(client: sdk, existing: [], target: PasskeySaveTarget(raw: raw), freshlyVerified: true, authorized: { true })
        let existing = try await keys(first.payload)
        let replaced = try await web.prepare(client: sdk, existing: existing, target: PasskeySaveTarget(raw: first.payload), freshlyVerified: true, authorized: { true })
        try assertPreserved(before: first.payload, after: replaced.payload)
        XCTAssertNotEqual(first.result.credentialId, replaced.result.credentialId)
        let response = try object(Data(XCTUnwrap(replaced.webResponse).utf8))
        XCTAssertEqual(response["rawId"] as? String, BrowserPasskeyRequest.encode(replaced.result.credentialId))
        XCTAssertNotNil(response["response"])
        let candidates = try await keys(replaced.payload)
        XCTAssertEqual(candidates.count, 2)
        for credential in candidates {
            let id = BrowserPasskeyRequest.encode(credential.info.credentialId)
            let assertionJSON = "{\"publicKey\":{\"rpId\":\"example.com\",\"challenge\":\"\(challenge)\",\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"\(id)\"}]}}"
            let assertion = try BrowserPasskeyRequest(url: "https://example.com/login", json: assertionJSON, creating: false)
            let result = try await assertion.assert(client: sdk, selected: credential, freshlyVerified: true, authorized: { true })
            let resultObject = try object(Data(result.utf8))
            XCTAssertEqual(resultObject["rawId"] as? String, id)
            let other = try XCTUnwrap(candidates.first { $0.id != credential.id })
            do {
                _ = try await assertion.assert(client: sdk, selected: other, freshlyVerified: true, authorized: { true })
                XCTFail("Browser must not return a credential outside allowCredentials")
            } catch {}
        }
    }
    #endif

    func testDestinationSelectionAndPublicAppendLayout() async throws {
        let added = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = added.payload
        let vault = try await openSession()
        let matching = PasskeyRegistrationRequest(rpID: request.rpID, userName: "different-login-username", userHandle: request.userHandle,
            clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [])
        let choices = PasskeyDestination.list(vault: vault, request: matching)
        XCTAssertEqual(choices.count, 1); XCTAssertTrue(choices[0].preferred); XCTAssertTrue(choices[0].hasPasskey)
        XCTAssertEqual(choices[0].revision, revision)
        XCTAssertFalse(PasskeyDestination.list(vault: vault, request: request)[0].preferred)
        vault.lock(); XCTAssertTrue(PasskeyDestination.list(vault: vault, request: matching).isEmpty)
    }

    func testRegistrationMatchesSavedSubdomainsWithoutCrossingBoundaries() {
        func item(_ url: String, _ rule: UriMatchType = .host) -> VaultItem {
            VaultItem(id: "fixture", name: "Plumtree", username: nil, password: nil, notes: nil,
                uris: [LoginUriView(uri: url, match: rule, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        }
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://account.plumtree.test/login"), rpID: "plumtree.test"))
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://account.plumtree.example/login"), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://plumtree.test"), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://plumtree.example.evil.test"), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://other.github.io"), rpID: "github.io"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://account.plumtree.example", .never), rpID: "plumtree.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("http://account.plumtree.example"), rpID: "plumtree.example"))
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://quillpad.example/login"), rpID: "quillpad.example"))
        XCTAssertTrue(PasskeyDestination.matchesRegistration(item("https://accounts.quillpad.example/login"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://quillpad.example.evil.example"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("http://quillpad.example/login"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://quillpad.test/login"), rpID: "quillpad.example"))
        XCTAssertFalse(PasskeyDestination.matchesRegistration(item("https://quillpad.example/login", .exact), rpID: "quillpad.example"))
    }

    func testQuillpadSuggestionAndAlternativeChooserDiscoverPersonalLogins() async throws {
        func record(_ name: String, _ username: String, _ website: String) async throws -> [String: Any] {
            var draft = LoginDraft(); draft.name = name; draft.username = username; draft.websites = website
            var cipher = try object(await LoginDraft.payload(raw: nil, draft: draft, client: sdk))
            cipher["id"] = UUID().uuidString; cipher["revisionDate"] = revision
            return cipher
        }
        let matching = try await record("Quillpad", "public.alex@example.com", "https://accounts.quillpad.example/login")
        let otherAccount = try await record("Quillpad other account", "other@example.com", "https://quillpad.example")
        let differentSite = try await record("Public unrelated login", "public.alex@example.com", "https://example.org")
        let older = try legacyLogin(id: UUID().uuidString, name: "Quillpad older login",
                                    website: "https://quillpad.example")
        var unsupported = try legacyLogin(id: UUID().uuidString, name: "Quillpad with attachment",
                                          website: "https://quillpad.example")
        unsupported["attachments"] = [["id": "public-attachment"]]
        let vault = try await openSession()
        let stored = try cache(raw)
        vault.cache = EncryptedVault(version: stored.version, server: stored.server, email: stored.email, kdf: stored.kdf,
            encryptedKey: stored.encryptedKey, encryptedPrivateKey: stored.encryptedPrivateKey,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"],
                "ciphers": [matching, otherAccount, differentSite, older, unsupported]]), syncedAt: .now)
        disk = vault.cache
        vault.items = try await VaultReader.read(client: sdk, response: XCTUnwrap(vault.cache).response(), scope: .fullVault).items
        let request = PasskeyRegistrationRequest(rpID: "quillpad.example", userName: "public.alex@example.com",
            userHandle: Data("public-quillpad".utf8), clientDataHash: self.request.clientDataHash,
            algorithms: [-7], excludedIDs: [])
        let choices = PasskeyDestination.list(vault: vault, request: request)
        XCTAssertEqual(choices.count, 5)
        XCTAssertEqual(PasskeyDestination.suggestedID(in: choices), matching["id"] as? String)
        XCTAssertTrue(choices.first { $0.id == matching["id"] as? String }?.preferred == true)
        XCTAssertTrue(choices.first { $0.id == otherAccount["id"] as? String }?.matchesWebsite == true)
        XCTAssertTrue(choices.first { $0.id == differentSite["id"] as? String }?.canSave == true)
        XCTAssertFalse(choices.first { $0.id == differentSite["id"] as? String }?.matchesWebsite == true)
        XCTAssertTrue(choices.first { $0.id == older["id"] as? String }?.canSave == true)
        XCTAssertTrue(choices.first { $0.id == older["id"] as? String }?.matchesWebsite == true)
        XCTAssertFalse(choices.first { $0.id == unsupported["id"] as? String }?.canSave == true)
        XCTAssertNotNil(choices.first { $0.id == unsupported["id"] as? String }?.unavailableReason)
        XCTAssertNil(PasskeyDestination.suggestedID(in: choices.filter {
            $0.id == unsupported["id"] as? String || $0.id == differentSite["id"] as? String
        }))
    }

    func testGitHubDestinationDomainRulesAndTwoAccounts() async throws {
        var records: [[String: Any]] = []
        for (index, website) in ["https://github.com", "https://www.github.com", "https://github.com/login?return_to=settings"].enumerated() {
            var draft = LoginDraft(); draft.name = "GitHub \(index)"; draft.username = "password-email@example.com"
            draft.websites = website
            var record = try object(await LoginDraft.payload(raw: nil, draft: draft, client: sdk))
            record["id"] = UUID().uuidString; record["revisionDate"] = revision
            records.append(record)
        }
        let vault = try await openSession()
        let stored = try cache(raw)
        vault.cache = EncryptedVault(version: stored.version, server: stored.server, email: stored.email, kdf: stored.kdf,
            encryptedKey: stored.encryptedKey, encryptedPrivateKey: stored.encryptedPrivateKey,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": records]), syncedAt: .now)
        disk = vault.cache
        vault.items = try await VaultReader.read(client: sdk, response: XCTUnwrap(vault.cache).response(), scope: .fullVault).items
        let github = PasskeyRegistrationRequest(rpID: "github.com", userName: "github-handle", userHandle: request.userHandle,
            clientDataHash: request.clientDataHash, algorithms: [-7], excludedIDs: [])
        let choices = PasskeyDestination.list(vault: vault, request: github)
        XCTAssertEqual(choices.filter(\.matchesWebsite).count, 3)
        XCTAssertEqual(PasskeyDestination.suggestedID(in: choices), choices.first?.id)
        XCTAssertFalse(choices.contains(where: \.preferred)) // Different username must still preselect a login.
        let two = Array(choices.prefix(2))
        XCTAssertEqual(PasskeyDestination.suggestedID(in: two), two[0].id)
        for site in ["https://github.com.evil.example", "https://other.github.io", "http://github.com"] {
            let item = VaultItem(id: "public", name: "Public", username: nil, password: nil, notes: nil,
                uris: [LoginUriView(uri: site, match: .domain, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
            XCTAssertFalse(DomainMatcher.matches(item, services: ["https://github.com"]))
        }
    }

    func testAssertionsAcrossDuplicateEntriesAndMultipleCredentialsVerifyCryptographically() async throws {
        let first = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        let second = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: keys(first.payload), target: PasskeySaveTarget(raw: first.payload), authorized: { true })
        let third = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: keys(second.payload), authorized: { true })
        let stored = try cache(raw)
        let duplicateCache = EncryptedVault(version: stored.version, server: stored.server, email: stored.email, kdf: stored.kdf,
            encryptedKey: stored.encryptedKey, encryptedPrivateKey: stored.encryptedPrivateKey,
            sync: try data(["ciphers": [object(second.payload), object(third.payload)]]), syncedAt: .now)
        let discover = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [])
        let all = try await Passkeys.read(client: sdk, cache: duplicateCache, request: discover)
        XCTAssertEqual(all.count, 3)
        XCTAssertEqual(Set(all.map(\.id)).count, 3)
        for registration in [first, second, third] {
            let allowed = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [registration.result.credentialId])
            let candidates = try await Passkeys.read(client: sdk, cache: duplicateCache, request: allowed)
            XCTAssertEqual(candidates.count, 1)
            let signed = try await Passkeys.assert(client: sdk, selected: XCTUnwrap(candidates.first), request: allowed, stillAuthorized: { true })
            try verifySignature(registration: registration.result, assertion: signed)
        }
        for invalid in [PasskeyRequest(rpID: "evil.example.com", clientDataHash: request.clientDataHash, allowedIDs: []),
                        PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [Data([255])])] {
            let none = try await Passkeys.read(client: sdk, cache: duplicateCache, request: invalid)
            XCTAssertTrue(none.isEmpty)
            do {
                _ = try await Passkeys.assert(client: sdk, selected: all[0], request: invalid, stillAuthorized: { true })
                XCTFail("Wrong RP or allowed ID must never sign")
            } catch {}
        }
        let before = (try object(first.payload)["login"] as! [String: Any])["fido2Credentials"] as! [[String: Any]]
        let after = (try object(second.payload)["login"] as! [String: Any])["fido2Credentials"] as! [[String: Any]]
        XCTAssertTrue(NSDictionary(dictionary: before[0]).isEqual(to: after[0]))
        // A response that drops an old key must not complete registration.
        do {
            try await PasskeyRegistration.verify(raw: first.payload, client: sdk, request: request,
                credentialID: first.result.credentialId, expectedPayload: second.payload, preservesLogin: true)
            XCTFail("Dropped credential must fail verification")
        } catch {}
    }

    func testMalformedSiblingDoesNotHideAllowedCredential() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { true })
        var record = try object(created.payload)
        var login = record["login"] as! [String: Any]
        let credentials = login["fido2Credentials"] as! [[String: Any]]
        login["fido2Credentials"] = ["public-invalid-fixture", ["credentialId": "public-invalid-fixture"]] as [Any] + credentials
        record["login"] = login
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [created.result.credentialId])
        let matches = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion)
        XCTAssertEqual(matches.count, 1)
        do {
            _ = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion, registrationCheck: true)
            XCTFail("Registration must fail closed if exclusions cannot be checked")
        } catch {}
        login["fido2Credentials"] = "public-invalid-list"
        record["login"] = login
        do {
            _ = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion, registrationCheck: true)
            XCTFail("Malformed active list must fail closed")
        } catch {}
        record["deletedDate"] = revision
        let deleted = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion, registrationCheck: true)
        XCTAssertTrue(deleted.isEmpty) // Trash must not block a new registration.

    }

    private func verifySignature(registration: MakeCredentialResult, assertion: GetAssertionResult) throws {
        // ES256 COSE_Key: map {1:2, 3:-7, -1:1, -2:x, -3:y} from the registration,
        // not from the private key in storage. This fixture expects the SDK's canonical encoding.
        let bytes = [UInt8](registration.authenticatorData)
        XCTAssertGreaterThan(bytes.count, 55)
        let length = Int(bytes[53]) * 256 + Int(bytes[54])
        let cose = Array(bytes.dropFirst(55 + length))
        XCTAssertEqual(Array(cose.prefix(10)), [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20])
        XCTAssertEqual(cose.count, 77)
        guard cose.count == 77 else { return }
        XCTAssertEqual(Array(cose[42..<45]), [0x22, 0x58, 0x20])
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data([4] + cose[10..<42] + cose[45..<77]))
        let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: assertion.authenticatorData + request.clientDataHash))
        XCTAssertFalse(publicKey.isValidSignature(signature, for: assertion.authenticatorData + Data(repeating: 9, count: 32)))
        XCTAssertEqual(assertion.authenticatorData.prefix(32), Data(SHA256.hash(data: Data(request.rpID.utf8))))
        XCTAssertEqual(assertion.authenticatorData[32] & 0x05, 0x01)
        XCTAssertEqual(assertion.authenticatorData[32] & 0x18, registration.authenticatorData[32] & 0x18)
        XCTAssertEqual(assertion.authenticatorData[33..<37], Data(repeating: 0, count: 4))
        XCTAssertEqual(assertion.credentialId, registration.credentialId)
        XCTAssertEqual(assertion.userHandle, request.userHandle)
    }

    func testTrashedPasskeyIsExcludedAndRestoredCredentialStillSigns() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], authorized: { true })
        var record = try object(created.payload)
        record["deletedDate"] = revision
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: [created.result.credentialId])
        let hidden = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion)
        XCTAssertTrue(hidden.isEmpty)
        record["deletedDate"] = NSNull()
        let restored = try await Passkeys.read(client: sdk, cache: cache(data(record)), request: assertion)
        XCTAssertEqual(restored.count, 1)
        let signed = try await Passkeys.assert(client: sdk, selected: XCTUnwrap(restored.first), request: assertion, stillAuthorized: { true })
        try verifySignature(registration: created.result, assertion: signed)
    }

    private func openSession() async throws -> VaultSession {
        disk = try cache(raw)
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [PasskeyUpdateProtocol.self]) }, loadCache: { self.disk },
            persistCache: { if self.failPersistence { throw URLError(.cannotWriteToFile) }; self.disk = $0; self.writes += 1 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        session = vault; await vault.unlock(password: TEST_PASSWORD); XCTAssertTrue(vault.isUnlocked)
        PasskeyUpdateProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.url?.path == "/api/sync" {
                var cipher = try object(raw)
                if staleSync { cipher["revisionDate"] = "2026-10-12T01:00:00Z" }
                return (200, try cache(data(cipher)).sync)
            }
            if request.httpMethod == "PUT" {
                try onPut?()
                puts += 1
                XCTAssertEqual(request.url?.path, "/api/ciphers/" + itemID)
                var saved = try object(Self.body(request))
                XCTAssertEqual(saved["lastKnownRevisionDate"] as? String, revision)
                if lostResponse { throw URLError(.networkConnectionLost) }
                if tamperResponse { saved.removeValue(forKey: "notes") }
                if lockOnWrite { vault.lock() }
                saved["revisionDate"] = "2026-10-12T02:00:00Z"
                return (200, try data(saved))
            }
            var cipher = try object(raw)
            if stalePreflight { cipher["revisionDate"] = "2026-10-12T01:00:00Z" }
            return (200, try data(cipher))
        }
        return vault
    }
    private static func body(_ request: URLRequest) -> Data {
        if let data = request.httpBody { return data }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open(); defer { stream.close() }
        var data = Data(), bytes = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable { let count = stream.read(&bytes, maxLength: bytes.count); if count <= 0 { break }; data.append(contentsOf: bytes.prefix(count)) }
        return data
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

    func testOutstandingRecoveryBlocksUnlockedProvidersAndSafariUntilReconciled() async throws {
        let created = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = created.payload
        let probe = RecoveryProbe()
        recovery = probe.observing(recovery)
        let desktop = try await openSession()
        let snapshot = try XCTUnwrap(disk)
        func provider(_ scope: VaultReadScope) -> VaultSession {
            VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, readScope: scope,
                recovery: recovery, apiFactory: { try VaultAPI(server: $0, protocolClasses: [PasskeyUpdateProtocol.self]) },
                loadCache: { self.disk }, persistCache: { self.disk = $0; self.writes += 1 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        }
        let native = provider(.autoFill(recordID: nil)), safari = provider(.browser)
        let receiver = provider(.autoFill(recordID: nil))
        await native.unlock(password: TEST_PASSWORD)
        await safari.unlock(password: TEST_PASSWORD)
        defer { native.lock(); safari.lock(); receiver.lock() }
        let assertion = PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash,
            allowedIDs: [created.result.credentialId], freshlyVerified: true)
        await native.loadPasskeys(for: assertion)
        let selected = try XCTUnwrap(native.passkeys.first)
        let site = "https://example.com"
        let broker = SafariCredentialBroker(vault: safari)
        func offer(_ mode: String) async throws -> SafariFillRequest {
            var selection = SafariFillRequest(id: UUID().uuidString, action: "list", url: site, tab: 1,
                document: UUID().uuidString, mode: mode)
            let list = await broker.handle(selection)
            XCTAssertEqual(list.suggestions?.first?.id, itemID)
            selection.action = "select"; selection.itemID = itemID; selection.token = try XCTUnwrap(list.token)
            return selection
        }
        for denied in [true, false] {
            let receipt = try XCTUnwrap(desktop.providerReceipt())
            XCTAssertTrue(receiver.acceptsProviderReceipt(receipt))
            let login = try await offer("login"), otp = try await offer("code")
            if denied { probe.denied.withLock { $0 = true } }
            else { try VaultWriteRecovery(directory: directory).mark() }
            XCTAssertTrue(recovery.required)
            XCTAssertFalse(desktop.canReleaseCredentials())
            XCTAssertFalse(native.canReleaseCredentials())
            XCTAssertNil(native.autoFillLogin(id: itemID, services: [site]))
            XCTAssertNil(try native.verificationCode(itemID: itemID, at: .now))
            XCTAssertNil(desktop.providerReceipt())
            XCTAssertFalse(receiver.acceptsProviderReceipt(receipt))
            let refused = await native.assertPasskey(id: selected.id, request: assertion)
            XCTAssertNil(refused)
            for selection in [login, otp] {
                let result = await broker.handle(selection)
                XCTAssertNil(result.credential)
                XCTAssertEqual(result.status, "locked")
            }
            XCTAssertTrue(native.isUnlocked && desktop.isUnlocked && safari.isUnlocked)
            if denied {
                probe.denied.withLock { $0 = false }
            } else {
                // A separate online unlock confirms the same encrypted snapshot.
                PasskeyUpdateProtocol.handler = { request in
                    if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                    return (200, snapshot.sync)
                }
                await receiver.unlock(password: TEST_PASSWORD)
                XCTAssertTrue(receiver.isUnlocked, receiver.error ?? "")
                XCTAssertEqual(writes, 1)
            }
            XCTAssertFalse(recovery.required)
            XCTAssertTrue(receiver.acceptsProviderReceipt(receipt))
            XCTAssertEqual(native.autoFillLogin(id: itemID, services: [site])?.password, "public-preserved-password")
            XCTAssertNotNil(try native.verificationCode(itemID: itemID, at: .now))
            let signed = await native.assertPasskey(id: selected.id, request: assertion)
            XCTAssertNotNil(signed)
            for selection in [login, otp] {
                let stale = await broker.handle(selection)
                XCTAssertNil(stale.credential)
                let fresh = await broker.handle(try await offer(selection.mode))
                XCTAssertNotNil(fresh.credential)
            }
        }
    }

    func testRegistrationRejectsForeignRecoveryAndReleasesOnlyAfterItsOwnCommit() async throws {
        let probe = RecoveryProbe()
        recovery = probe.observing(recovery)
        let vault = try await openSession()
        let choice = PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision))
        let receipt = try XCTUnwrap(vault.providerReceipt())
        for denied in [true, false] {
            if denied { probe.denied.withLock { $0 = true } }
            else { try recovery.mark() }
            let blocked = await vault.registerPasskey(request, choice: choice)
            XCTAssertNil(blocked)
            XCTAssertEqual(puts, 0)
            XCTAssertEqual(writes, 0)
            XCTAssertTrue(recovery.required)
            probe.denied.withLock { $0 = false }
        }
        try recovery.clear()
        onPut = { [unowned self, unowned vault] in
            XCTAssertTrue(self.recovery.required)
            XCTAssertFalse(vault.canReleaseCredentials())
            XCTAssertFalse(vault.acceptsProviderReceipt(receipt))
            XCTAssertNil(vault.providerReceipt())
            XCTAssertEqual(self.writes, 0)
        }
        let result = await vault.registerPasskey(request, choice: choice)
        XCTAssertNotNil(result, vault.error ?? "")
        XCTAssertEqual(puts, 1)
        XCTAssertEqual(writes, 1)
        XCTAssertFalse(recovery.required)
        XCTAssertFalse(vault.acceptsProviderReceipt(receipt))
        XCTAssertTrue(vault.acceptsProviderReceipt(vault.providerReceipt()))
    }

    func testSessionUpdatesInsteadOfCreatingAndVerifiesCacheBeforeCompletion() async throws {
        let vault = try await openSession()
        let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
        XCTAssertNotNil(result, vault.error ?? ""); XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1)
        XCTAssertFalse(recovery.required); XCTAssertFalse(vault.registrationNeedsReview)
        XCTAssertEqual(vault.items.count, 1); XCTAssertEqual(vault.items.first?.password, "public-preserved-password")
        XCTAssertEqual(try disk?.response().ciphers.first?.id, itemID)
    }
    func testRegistrationUpgradesSupportedLegacyLoginAndPreservesEveryMappedValue() async throws {
        raw = try data(legacyLogin())
        let before = try await sdk.vault().ciphers().decrypt(
            cipher: JSONDecoder().decode(EncryptedCipher.self, from: raw).sdkValue(includeHistory: true))
        let vault = try await openSession()
        let destination = try XCTUnwrap(PasskeyDestination.list(vault: vault, request: request).first)
        XCTAssertTrue(destination.canSave)
        let result = await vault.registerPasskey(request, choice: destination.choice)
        XCTAssertNotNil(result, vault.error ?? "")
        XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1)
        let saved = try XCTUnwrap(disk?.response().ciphers.first)
        XCTAssertNotNil(saved.key)
        let after = try await sdk.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertEqual(after.name, before.name)
        XCTAssertEqual(after.notes, before.notes)
        XCTAssertEqual(after.login?.username, before.login?.username)
        XCTAssertEqual(after.login?.password, before.login?.password)
        XCTAssertEqual(after.login?.totp, before.login?.totp)
        XCTAssertEqual(after.login?.uris?.map(\.uri), before.login?.uris?.map(\.uri))
        XCTAssertEqual(after.fields, before.fields)
        XCTAssertEqual(after.passwordHistory, before.passwordHistory)
        XCTAssertEqual(saved.folderId, "00000000-0000-0000-0000-000000000092")
        XCTAssertEqual(saved.favorite, true)
        let stored = try object(XCTUnwrap(disk?.sync))
        let storedCipher = try XCTUnwrap((stored["ciphers"] as? [[String: Any]])?.first)
        let savedKeys = try await keys(data(storedCipher))
        XCTAssertEqual(savedKeys.count, 1)
        XCTAssertFalse(recovery.required)
    }
    func testRegistrationRefusesLegacyAttachmentBeforeServerWrite() async throws {
        var record = try legacyLogin()
        record["attachments"] = [["id": "public-attachment"]]
        raw = try data(record)
        XCTAssertThrowsError(try PasskeyRegistration.validateTarget(raw))
        XCTAssertFalse(LoginDraft.canUpgradeLegacy(raw))
        let vault = try await openSession()
        let choice = PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision))
        let result = await vault.registerPasskey(request, choice: choice)
        XCTAssertNil(result)
        XCTAssertEqual(puts, 0); XCTAssertEqual(writes, 0)
        XCTAssertFalse(recovery.required)
    }
    func testSessionAppendsToTheSelectedExistingLogin() async throws {
        let old = try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [], target: PasskeySaveTarget(raw: raw), authorized: { true })
        raw = old.payload
        let vault = try await openSession()
        let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
        XCTAssertNotNil(result, vault.error ?? ""); XCTAssertNotEqual(result?.credentialId, old.result.credentialId)
        XCTAssertEqual(puts, 1); XCTAssertEqual(writes, 1); XCTAssertEqual(vault.items.count, 1)
        let root = try object(XCTUnwrap(disk?.sync))
        let saved = try data(XCTUnwrap((root["ciphers"] as? [[String: Any]])?.first))
        let savedKeys = try await keys(saved)
        XCTAssertEqual(savedKeys.count, 2)
        XCTAssertEqual(Set(savedKeys.map { $0.info.credentialId }), Set([old.result.credentialId, try XCTUnwrap(result?.credentialId)]))
        XCTAssertFalse(recovery.required)
    }
    func testRegistrationRejectsChangedSecretWithSameServerRevision() async throws {
        let vault = try await openSession()
        let choice = try XCTUnwrap(PasskeyDestination.list(vault: vault, request: request).first?.choice)
        var row = try object(raw)
        var login = try XCTUnwrap(row["login"] as? [String: Any])
        login["password"] = row["name"]
        row["login"] = login
        raw = try data(row)
        let result = await vault.registerPasskey(request, choice: choice)
        XCTAssertNil(result)
        XCTAssertEqual(puts, 0)
        XCTAssertFalse(recovery.required)
    }

    func testSessionRejectsStaleChoiceBeforeWriting() async throws {
        for preflight in [false, true] {
            let vault = try await openSession(); staleSync = !preflight; stalePreflight = preflight
            let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
            XCTAssertNil(result); XCTAssertEqual(puts, 0); XCTAssertFalse(recovery.required)
            vault.lock()
        }
    }
    func testUncertainWriteTamperLockAndPersistenceFailureNeverCompleteRegistration() async throws {
        for failure in 0..<4 {
            lostResponse = failure == 0; tamperResponse = failure == 1; lockOnWrite = failure == 2; failPersistence = failure == 3
            let vault = try await openSession(); let before = disk?.sync
            let result = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
            XCTAssertNil(result); XCTAssertTrue(recovery.required); XCTAssertEqual(writes, 0); XCTAssertEqual(disk?.sync, before)
            XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty)
            XCTAssertTrue(vault.registrationNeedsReview)
            let again = await vault.registerPasskey(request, choice: PasskeySaveChoice(reviewed: .init(sessionGeneration: vault.sessionGeneration, itemID: itemID, revisionDate: revision)))
            XCTAssertNil(again); XCTAssertEqual(puts, failure + 1)
            vault.lock(); try recovery.clear()
        }
    }
}

private final class PasskeyUpdateProtocol: URLProtocol, @unchecked Sendable {
    @MainActor static var handler: ((URLRequest) throws -> (Int, Data)?)?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reference = FixtureProtocolReference(value: self)
        Task { @MainActor in reference.value.respond() }
    }
    @MainActor private func respond() {
            do {
                guard let (status, data) = try PasskeyUpdateProtocol.handler?(request) else { return }
                client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
            } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
