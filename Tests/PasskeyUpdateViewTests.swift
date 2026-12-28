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
@testable import VaultCore

@MainActor final class PasskeyUpdateViewTests: PasskeyUpdateFixture {
    #if os(macOS)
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

    #endif
}
