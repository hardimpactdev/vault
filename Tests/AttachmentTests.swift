import XCTest
import Foundation
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
import BitwardenSdk
@testable import Vault

final class AttachmentTests: XCTestCase {
    func testCopyPreservesKeyAndUnicodeTextExactly() throws {
        let key = "-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n"
        for text in [key, "GREETING=héllo 🌍\r\n"] {
            XCTAssertEqual(try AttachmentText.decode(Data(text.utf8)), text)
        }
    }

    func testCopyRejectsBinaryNULAndMalformedUTF8() {
        for data in [Data([0x89, 0x50, 0x4e, 0x47]), Data("a\0b".utf8), Data([0xc3, 0x28])] {
            XCTAssertThrowsError(try AttachmentText.decode(data)) { error in
                XCTAssertEqual(error.localizedDescription, "Only UTF-8 text files up to 1 MB can be copied.")
            }
        }
    }

    func testCopyLimitCountsBytesAndIncludesOneMiB() throws {
        let text = String(repeating: "é", count: 512 * 1_024)
        XCTAssertEqual(try AttachmentText.decode(Data(text.utf8)), text)
        XCTAssertThrowsError(try AttachmentText.decode(Data((text + "a").utf8)))
    }

    @MainActor func testAttachmentControlsWithPublicFixture() throws {
        for scheme in [ColorScheme.light, .dark] {
            try captureAttachmentControls(scheme)
        }
    }

    @MainActor private func captureAttachmentControls(_ scheme: ColorScheme) throws {
        let vault = isolatedVaultSession()
        vault.cache = nil
        var item = VaultItem(id: "public-ui-fixture", name: "Attachment layout", username: nil,
            password: nil, notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
        item.attachments = [VaultAttachment(id: "public-file", name: "Installation instructions.pdf", size: "128 KB"),
                            VaultAttachment(id: "public-key", name: "AuthKey_Example.p8", size: "257 B")]
        vault.items = [item]; vault.isUnlocked = true
        let content = ItemDetailView(vault: vault, item: item).environment(\.scenePhase, .active).environment(\.colorScheme, scheme)
        #if os(macOS)
        let host = NSHostingView(rootView: content)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 680, height: 360),
            styleMask: [.titled], backing: .buffered, defer: false)
        window.contentView = host
        window.appearance = NSAppearance(named: scheme == .dark ? .darkAqua : .aqua)
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let rep = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: rep)
        let data = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: content.environment(\.scenePhase, .active))
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.overrideUserInterfaceStyle = scheme == .dark ? .dark : .light
        window.rootViewController = host; window.makeKeyAndVisible()
        host.view.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        window.isHidden = true
        #endif
        attachment.name = "Attachment controls - \(scheme)"; attachment.lifetime = .keepAlways
        add(attachment)
    }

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

    private func fixture(_ client: Client, legacy: Bool = false) async throws -> Data {
        if legacy {
            let name = try client.vault().folders().encrypt(folder: FolderView(id: nil, name: "Public legacy fixture", revisionDate: .now)).name
            return try JSONSerialization.data(withJSONObject: ["id": UUID().uuidString, "type": 2,
                "name": name, "secureNote": ["type": 0], "revisionDate": "2026-10-11T00:00:00Z"])
        }
        return try await LoginDraft.payload(raw: nil,
            draft: LoginDraft(name: "Public attachment fixture", username: "public", password: "public-password"), client: client)
    }

    func testSDKAttachmentRoundTripForModernAndLegacyEntries() async throws {
        let client = try await client()
        for legacy in [false, true] {
            let raw = try await fixture(client, legacy: legacy)
            let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
            for bytes in [Data(), Data("public attachment contents".utf8)] {
                let encrypted = try AttachmentUpload.encrypt(bytes: bytes, name: "public-fixture.txt", cipher: cipher.sdkValue(), client: client)
                XCTAssertNotEqual(encrypted.contents, bytes)
                XCTAssertNotEqual(encrypted.attachment.fileName, "public-fixture.txt")
                var object = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
                object["attachments"] = [["id": "abc123", "fileName": encrypted.attachment.fileName!,
                    "key": encrypted.attachment.key!, "size": String(encrypted.contents.count)]]
                let saved = try JSONDecoder().decode(EncryptedCipher.self, from: JSONSerialization.data(withJSONObject: object))
                try AttachmentUpload.verify(saved, itemID: cipher.id, attachmentID: "abc123", encrypted: encrypted)
                let view = try await client.vault().ciphers().decrypt(cipher: saved.sdkValue())
                let attachment = try XCTUnwrap(view.attachments?.first)
                XCTAssertEqual(attachment.fileName, "public-fixture.txt")
                XCTAssertEqual(try client.vault().attachments().decryptBuffer(cipher: saved.sdkValue(), attachment: attachment, buffer: encrypted.contents), bytes)
                var damaged = encrypted.contents
                damaged[damaged.count - 1] ^= 1
                XCTAssertThrowsError(try client.vault().attachments().decryptBuffer(cipher: saved.sdkValue(), attachment: attachment, buffer: damaged))
                XCTAssertThrowsError(try AttachmentUpload.verify(saved, itemID: cipher.id, attachmentID: "different", encrypted: encrypted))
                // Uploads attach to the existing key. They never rewrite login/OTP/opaque fields.
                XCTAssertEqual(saved.key, cipher.key)
                XCTAssertEqual(saved.login?.password, cipher.login?.password)
            }
        }
    }

    func testBoundsPermissionsAndResponseValidation() async throws {
        let client = try await client()
        let raw = try await fixture(client)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        XCTAssertThrowsError(try AttachmentUpload.encrypt(bytes: Data(count: AttachmentUpload.plaintextLimit + 1), name: "large.txt", cipher: cipher.sdkValue(), client: client))
        let max = try AttachmentUpload.encrypt(bytes: Data(count: AttachmentUpload.plaintextLimit), name: "max.bin", cipher: cipher.sdkValue(), client: client)
        XCTAssertLessThanOrEqual(max.contents.count, VaultAPI.attachmentLimit)
        for (field, value) in [("organizationId", UUID().uuidString as Any), ("deletedDate", "2026-10-11T00:00:00Z"), ("edit", false), ("viewPassword", false), ("archivedDate", "2026-10-11T00:00:00Z")] {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            object[field] = value
            let invalid = try JSONDecoder().decode(EncryptedCipher.self, from: JSONSerialization.data(withJSONObject: object))
            XCTAssertThrowsError(try AttachmentUpload.validate(invalid, itemID: cipher.id))
        }
        XCTAssertThrowsError(try VaultAPI.attachmentPath(cipherID: cipher.id, attachmentID: "../other"))
        XCTAssertThrowsError(try VaultAPI.checkedAttachmentURL("https://attacker.invalid/file", server: URL(string: "https://vault.invalid")!))
    }

    func testDirectUploadAndRemovalHTTPContract() async throws {
        let client = try await client()
        let raw = try await fixture(client)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        let encrypted = try AttachmentUpload.encrypt(bytes: Data("public bytes".utf8), name: "private-filename.txt", cipher: cipher.sdkValue(), client: client)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
        object["attachments"] = [["id": "abc123", "fileName": encrypted.attachment.fileName!, "key": encrypted.attachment.key!, "size": String(encrypted.contents.count)]]
        let reservation = try JSONSerialization.data(withJSONObject: ["attachmentId": "abc123", "fileUploadType": 0,
            "url": "/ciphers/" + cipher.id + "/attachment/abc123", "cipherResponse": object])
        let id = cipher.id
        AttachmentProtocol.handler = { request in
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer public-test-token")
            XCTAssertEqual(request.url?.host, "vault.invalid")
            if request.url?.path.hasSuffix("/v2") == true {
                XCTAssertEqual(request.httpMethod, "POST")
                let body = try AttachmentProtocol.body(request)
                let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
                XCTAssertEqual(json["key"] as? String, encrypted.attachment.key)
                XCTAssertEqual(json["fileName"] as? String, encrypted.attachment.fileName)
                XCTAssertEqual(json["fileSize"] as? Int, encrypted.contents.count)
                XCTAssertFalse(String(decoding: body, as: UTF8.self).contains("private-filename.txt"))
                return (200, reservation)
            }
            XCTAssertEqual(request.url?.path, "/api/ciphers/" + id + "/attachment/abc123")
            if request.httpMethod == "POST" {
                XCTAssertTrue(request.value(forHTTPHeaderField: "Content-Type")?.hasPrefix("multipart/form-data; boundary=Vault-") == true)
                let body = try AttachmentProtocol.body(request)
                XCTAssertNotNil(body.range(of: encrypted.contents))
                XCTAssertFalse(String(decoding: body, as: UTF8.self).contains("private-filename.txt"))
            } else { XCTAssertEqual(request.httpMethod, "DELETE") }
            return (200, Data())
        }
        defer { AttachmentProtocol.handler = nil }
        let api = try VaultAPI(server: "https://vault.invalid", protocolClasses: [AttachmentProtocol.self])
        defer { api.close() }
        let result = try await api.reserveAttachment(cipherID: id, fileName: encrypted.attachment.fileName!, key: encrypted.attachment.key!, size: encrypted.contents.count, token: "public-test-token")
        try AttachmentUpload.verify(result.cipherResponse, itemID: id, attachmentID: result.attachmentId, encrypted: encrypted)
        let multipart = VaultAPI.attachmentBody(encrypted: encrypted.contents, boundary: "test-boundary")
        XCTAssertNotNil(multipart.range(of: encrypted.contents))
        XCTAssertFalse(String(decoding: multipart, as: UTF8.self).contains("private-filename.txt"))
        try await api.uploadAttachment(cipherID: id, attachmentID: result.attachmentId, encrypted: encrypted.contents, token: "public-test-token") { _ in }
        try await api.removeAttachment(cipherID: id, attachmentID: result.attachmentId, token: "public-test-token")
    }

    func testClosingTransportCancelsAnInFlightUpload() async throws {
        let started = expectation(description: "Upload started")
        HoldingAttachmentProtocol.onStart = { started.fulfill() }
        defer { HoldingAttachmentProtocol.onStart = nil }
        let api = try VaultAPI(server: "https://vault.invalid", protocolClasses: [HoldingAttachmentProtocol.self])
        let task = Task {
            try await api.uploadAttachment(cipherID: UUID().uuidString, attachmentID: "abc123",
                encrypted: Data("encrypted public fixture".utf8), token: "public-token") { _ in }
        }
        await fulfillment(of: [started], timeout: 3)
        api.close()
        do { try await task.value; XCTFail("Closing the transport must cancel the transfer") }
        catch { XCTAssertEqual((error as? URLError)?.code, .cancelled) }
    }

    func testUploadResponseBodyIsBounded() async throws {
        AttachmentProtocol.handler = { _ in (200, Data(count: VaultAPI.responseLimit + 1)) }
        defer { AttachmentProtocol.handler = nil }
        let api = try VaultAPI(server: "https://vault.invalid", protocolClasses: [AttachmentProtocol.self])
        defer { api.close() }
        do {
            try await api.uploadAttachment(cipherID: UUID().uuidString, attachmentID: "abc123",
                encrypted: Data("encrypted public fixture".utf8), token: "public-token") { _ in }
            XCTFail("An oversized upload reply must be rejected")
        } catch { XCTAssertEqual(error.localizedDescription, "The server response is too large.") }
    }

    func testUploadFailureAndUntrustedReservationDoNotSucceed() async throws {
        let client = try await client()
        let raw = try await fixture(client)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
        let id = try XCTUnwrap(object["id"] as? String)
        let reservation = try JSONSerialization.data(withJSONObject: ["attachmentId": "abc123", "fileUploadType": 0,
            "url": "https://attacker.invalid/upload", "cipherResponse": object])
        AttachmentProtocol.handler = { request in
            if request.url?.path.hasSuffix("/v2") == true { return (200, reservation) }
            return (500, Data("raw-sensitive-server-error".utf8))
        }
        defer { AttachmentProtocol.handler = nil }
        let api = try VaultAPI(server: "https://vault.invalid", protocolClasses: [AttachmentProtocol.self])
        defer { api.close() }
        do {
            _ = try await api.reserveAttachment(cipherID: id, fileName: "encrypted", key: "encrypted", size: 50, token: "public-token")
            XCTFail("Must reject arbitrary upload URLs")
        } catch { XCTAssertFalse(error.localizedDescription.contains("raw-sensitive")) }
        do {
            try await api.uploadAttachment(cipherID: id, attachmentID: "abc123", encrypted: Data(), token: "public-token") { _ in }
            XCTFail("Must not report upload success after an HTTP failure")
        } catch { XCTAssertFalse(error.localizedDescription.contains("raw-sensitive")) }
        do {
            try await api.removeAttachment(cipherID: id, attachmentID: "abc123", token: "public-token")
            XCTFail("Must not report removal success after an HTTP failure")
        } catch { XCTAssertFalse(error.localizedDescription.contains("raw-sensitive")) }
    }
}

private final class AttachmentProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var storedHandler: (@Sendable (URLRequest) throws -> (Int, Data))?
    static var handler: (@Sendable (URLRequest) throws -> (Int, Data))? {
        get { lock.withLock { storedHandler } }
        set { lock.withLock { storedHandler = newValue } }
    }
    static func body(_ request: URLRequest) throws -> Data {
        if let body = request.httpBody { return body }
        let stream = try XCTUnwrap(request.httpBodyStream)
        stream.open()
        defer { stream.close() }
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count < 0 { throw stream.streamError ?? URLError(.cannotDecodeContentData) }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(count))
        }
        return result
    }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        do {
            guard let handler = Self.handler else { throw URLError(.badServerResponse) }
            let (status, data) = try handler(request)
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}

private final class HoldingAttachmentProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var callback: (@Sendable () -> Void)?
    static var onStart: (@Sendable () -> Void)? {
        get { lock.withLock { callback } }
        set { lock.withLock { callback = newValue } }
    }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { Self.onStart?() }
    override func stopLoading() {}
}
