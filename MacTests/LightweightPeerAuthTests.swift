import XCTest
import LightweightCodeRequirements
import Security
@testable import Vault

@MainActor final class LightweightPeerAuthTests: XCTestCase {
    let team = "9SVJ4SYB9B"
    let identifier = "com.nckrtl.vault.mac"

    private func selfToken() throws -> audit_token_t {
        try XCTUnwrap(ChromeNativeHost.processAudit(getpid())).withUnsafeBytes {
            $0.loadUnaligned(as: audit_token_t.self)
        }
    }

    func testSignedSelfAndClaimAreVerifiedOnlyWithDevelopmentOptIn() throws {
        let token = try selfToken()
        let expected = VerifiedPeerIdentity(teamIdentifier: team, signingIdentifier: identifier)
        XCTAssertEqual(try LightweightPeerAuth.verifyPeer(auditToken: token, expectedTeam: team,
            expectedSigningID: identifier, allowedCategories: .includingDevelopment).get(), expected)
        XCTAssertEqual(try LightweightPeerAuth.verifyClaimedIdentity(auditToken: token, teamIdentifier: team,
            signingIdentifier: identifier, allowedCategories: .includingDevelopment).get(), expected)
        XCTAssertEqual(LightweightPeerAuth.verifyPeer(auditToken: token, expectedTeam: team,
            expectedSigningID: identifier), .failure(.untrusted))
        XCTAssertEqual(try LightweightPeerAuth.requirement(team: team, signingID: identifier),
                       try ProcessCodeRequirement.allOf {
                           TeamIdentifier(team)
                           SigningIdentifier(identifier)
                           ValidationCategory.in(.developerID, .appStore)
                       })
    }

    func testWrongTeamAndWrongIdentifierFailClosed() throws {
        let token = try selfToken()
        XCTAssertEqual(LightweightPeerAuth.verifyPeer(auditToken: token, expectedTeam: "0000000000",
            expectedSigningID: identifier, allowedCategories: .includingDevelopment), .failure(.untrusted))
        XCTAssertEqual(LightweightPeerAuth.verifyPeer(auditToken: token, expectedTeam: team,
            expectedSigningID: "com.example.other", allowedCategories: .includingDevelopment), .failure(.wrongIdentifier))
        XCTAssertThrowsError(try LightweightPeerAuth.requirement(team: "", signingID: identifier))
        XCTAssertThrowsError(try LightweightPeerAuth.requirement(team: team, signingID: ""))
    }

    func testMissingSigningIdentifierStopsBeforeValidation() throws {
        // A dead token has the same nil identifier as unsigned code, without
        // requiring a machine that permits running unsigned executables.
        var token = try selfToken()
        token.val.5 = UInt32(Int32.max)
        let task = try XCTUnwrap(SecTaskCreateWithAuditToken(nil, token))
        XCTAssertNil(SecTaskCopySigningIdentifier(task, nil))
        XCTAssertEqual(LightweightPeerAuth.verifyPeer(auditToken: token, expectedTeam: team,
            expectedSigningID: identifier, allowedCategories: .includingDevelopment), .failure(.unsigned))
        XCTAssertFalse(ChromeNativeHost.trustedParent(Data([1]), client: .conn))
    }

    func testGenericInterpretersCannotBecomeTrustedSigners() {
        for name in ["sh", "bash", "zsh", "dash", "csh", "tcsh", "fish", "python", "python3", "node",
                     "bun", "deno", "ruby", "perl", "php", "osascript", "java", "swift", "expect",
                     "python3.13", "Python", "com.apple.sh", "/usr/local/bin/node"] {
            XCTAssertTrue(LightweightPeerAuth.isInterpreter(name), name)
            XCTAssertThrowsError(try LightweightPeerAuth.xpcPeerRequirement(team: team, signingID: name))
        }
        XCTAssertFalse(LightweightPeerAuth.isInterpreter("com.example.shelter"))
        XCTAssertFalse(ChromeNativeHost.isApplicationProcess(0))
    }
}

extension LightweightPeerAuthTests {
    func testPairingPinsOneKernelCategoryExcludingUnsignedAndAdHoc() throws {
        // Ad-hoc signatures have no team and validation category .none. No
        // pairing requirement accepts that category, including Debug.
        for (category, value) in [(PeerCategory.developerID, ValidationCategory.Value.developerID),
                                  (.appStore, .appStore)] {
            let rule = try category.requirement(team: team, signingID: identifier)
            XCTAssertEqual(rule, try ProcessCodeRequirement.allOf {
                TeamIdentifier(team)
                SigningIdentifier(identifier)
                ValidationCategory(value)
                ProcessCodeSigningFlags.isSuperset(of: .isHardenedRuntimeEnforced)
            })
            XCTAssertEqual(LightweightPeerAuth.verifyPeer(auditToken: try selfToken(), expectedTeam: team,
                expectedSigningID: identifier, allowedCategories: .includingDevelopment, pairedCategory: category),
                .failure(.untrusted))
        }
        XCTAssertEqual(try PeerCategory.development.requirement(team: team, signingID: identifier),
                       try ProcessCodeRequirement.allOf {
                           TeamIdentifier(team)
                           SigningIdentifier(identifier)
                           ValidationCategory(.development)
                       })
        XCTAssertFalse(LightweightPeerAuth.validClaim(team: "", signingID: identifier))
        XCTAssertFalse(LightweightPeerAuth.validClaim(team: team, signingID: "com.example.node"))
        XCTAssertFalse(LightweightPeerAuth.validClaim(team: team, signingID: "com.example.app\u{202e}"))
        var missing = try selfToken()
        missing.val.5 = UInt32(Int32.max)
        XCTAssertEqual(LightweightPeerAuth.verifyPeer(auditToken: missing, expectedTeam: team,
            expectedSigningID: identifier, allowedCategories: .includingDevelopment, pairedCategory: .development),
            .failure(.unsigned))
    }
}
