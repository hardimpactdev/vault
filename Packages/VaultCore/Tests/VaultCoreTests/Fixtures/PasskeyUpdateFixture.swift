import XCTest
import CryptoKit
import AuthenticationServices
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless PasskeyUpdateTests and the app-hosted passkey tests.
@MainActor class PasskeyUpdateFixture: XCTestCase {
    let itemID = "00000000-0000-0000-0000-000000000091"
    let revision = "2026-10-12T00:00:00Z"
    var sdk: Client!
    var raw: Data!
    var directory: URL!
    var recovery: VaultWriteRecovery!
    var session: VaultSession?
    var disk: EncryptedVault?
    var writes = 0
    var puts = 0
    var onPut: (() throws -> Void)?
    var staleSync = false
    var stalePreflight = false
    var lostResponse = false
    var tamperResponse = false
    var lockOnWrite = false
    var failPersistence = false
    let request = PasskeyRegistrationRequest(rpID: "example.com", userName: "public-passkey-user",
        userHandle: Data("public-account".utf8), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])
    override func setUp() async throws {
        sdk = try await fixtureClient()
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

    func object(_ raw: Data) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any]) }

    func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }

    func cache(_ raw: Data) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object(raw)]]), syncedAt: .now)
    }

    func openSession() async throws -> VaultSession {
        disk = try cache(raw)
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [PasskeyUpdateProtocol.self]) }, loadCache: { self.disk },
            persistCache: { if self.failPersistence { throw URLError(.cannotWriteToFile) }; self.disk = $0; self.writes += 1 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        session = vault; await vault.unlockFixture(); XCTAssertTrue(vault.isUnlocked)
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

    static func body(_ request: URLRequest) -> Data {
        if let data = request.httpBody { return data }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open(); defer { stream.close() }
        var data = Data(), bytes = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable { let count = stream.read(&bytes, maxLength: bytes.count); if count <= 0 { break }; data.append(contentsOf: bytes.prefix(count)) }
        return data
    }

    func legacyLogin(id: String = "00000000-0000-0000-0000-000000000091",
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

    func keys(_ raw: Data) async throws -> [VaultPasskey] {
        try await Passkeys.read(client: sdk, cache: cache(raw), request: PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: []), registrationCheck: true)
    }

    func assertPreserved(before: Data, after: Data) throws {
        let old = try object(before); let new = try object(after)
        for (key, value) in old where key != "login" && key != "lastKnownRevisionDate" {
            XCTAssertTrue(NSDictionary(dictionary: [key: value]).isEqual(to: [key: new[key] as Any]), "Changed \(key)")
        }
        let oldLogin = old["login"] as! [String: Any], newLogin = new["login"] as! [String: Any]
        for (key, value) in oldLogin where key != "fido2Credentials" {
            XCTAssertTrue(NSDictionary(dictionary: [key: value]).isEqual(to: [key: newLogin[key] as Any]), "Changed login.\(key)")
        }
    }

    func verifySignature(registration: MakeCredentialResult, assertion: GetAssertionResult) throws {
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

    /// Public login and passkey generated by the pinned macOS web SDK.
    /// iOS uses the upstream iOS SDK binary, so verify the encrypted wire format across both.
    func checkDesktopBrowserPasskeyCanBeReadAndUsed() async throws {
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
}

final class PasskeyUpdateProtocol: URLProtocol, @unchecked Sendable {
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
