import XCTest
@testable import Vault
@testable import VaultCore

/// Conn's passkey request (`kind: "passkey"`): who may send it, what it must look like,
/// and which WebAuthn error name a refused one gets. Public strings only.
final class ConnPasskeyRequestTests: XCTestCase {
    private static let challenge = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"

    private func get(rp: String? = "example.com", extra: String = "") -> String {
        let id = rp.map { #""rpId":"\#($0)","# } ?? ""
        return #"{"publicKey":{\#(id)\#(extra)"challenge":"\#(Self.challenge)"}}"#
    }

    private func create(rp: String? = "example.com", extra: String = "") -> String {
        let id = rp.map { #""id":"\#($0)","# } ?? ""
        return #"{"publicKey":{"rp":{\#(id)"name":"Example"},"user":{"id":"AQID","name":"demo-handle"},"# +
            #""pubKeyCredParams":[{"type":"public-key","alg":-7}],\#(extra)"challenge":"\#(Self.challenge)"}}"#
    }

    private func request(_ mode: String = "passkey-get", url: String = "https://example.com/login",
                         options: String? = nil) -> VaultPasskeyRequest {
        VaultPasskeyRequest(mode: mode, url: url, options: options ?? (mode == "passkey-get" ? get() : create()))
    }

    private func frame(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object)
    }

    private func rejection(_ request: VaultPasskeyRequest) -> BrowserPasskeyRequest.Rejection? {
        if case .failure(let rejection) = request.web() { rejection } else { nil }
    }

    // MARK: Who may send it

    @MainActor func testConnRelayAcceptsBothModesAndTheChromeRelayRefusesThem() throws {
        for mode in ["passkey-get", "passkey-create"] {
            let data = try JSONEncoder().encode(Wire(request(mode)))
            XCTAssertTrue(ChromeNativeHost.accepts(data, from: .conn), mode)
            XCTAssertFalse(ChromeNativeHost.accepts(data, from: .chrome), "The Chrome relay refuses Conn's passkey kind: \(mode)")
        }
    }

    @MainActor func testConnRelayRefusesChromesPasskeyRequestShape() throws {
        // Chrome's form has no `kind` and carries its own panel geometry; Conn may not send it.
        let chrome = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login", mode: "passkey-get",
            recentItemID: nil, choose: false, allowUnlock: true, passkeyOptions: get(),
            panel: ChromePanelState(windowID: 1, tabID: 1, revision: 1, left: 0, top: 0, width: 800, height: 600, contentInset: 80, visible: true))
        let data = try JSONEncoder().encode(chrome)
        XCTAssertTrue(ChromeNativeHost.accepts(data, from: .chrome))
        XCTAssertFalse(ChromeNativeHost.accepts(data, from: .conn))
    }

    @MainActor func testPasskeyFrameWithAnotherKindOrAnUnknownFieldIsRefused() throws {
        let good: [String: Any] = ["version": 1, "id": UUID().uuidString, "kind": "passkey", "mode": "passkey-get",
                                   "url": "https://example.com/login", "options": get()]
        XCTAssertTrue(ChromeNativeHost.accepts(try frame(good), from: .conn))
        for (key, value) in [("origin", "https://evil.example"), ("allowUnlock", true), ("panel", [String: Int]()), ("extra", 1)] as [(String, Any)] {
            var extra = good; extra[key] = value
            XCTAssertFalse(ChromeNativeHost.accepts(try frame(extra), from: .conn), "Unknown field \(key)")
            XCTAssertThrowsError(try JSONDecoder().decode(VaultPasskeyRequest.self, from: try frame(extra)), key)
        }
        var other = good; other["kind"] = "login"
        XCTAssertFalse(ChromeNativeHost.accepts(try frame(other), from: .conn))
        var missing = good; missing.removeValue(forKey: "options")
        XCTAssertFalse(ChromeNativeHost.accepts(try frame(missing), from: .conn))
        var typed = good; typed["version"] = "1"
        XCTAssertFalse(ChromeNativeHost.accepts(try frame(typed), from: .conn))
    }

    // MARK: The envelope

    func testEnvelopeNeedsVersionOneUUIDKindModeAndSizes() throws {
        XCTAssertTrue(request().hasValidEnvelope)
        XCTAssertTrue(request("passkey-create").hasValidEnvelope)
        let json = try String(decoding: frame(["version": 2, "id": UUID().uuidString, "kind": "passkey", "mode": "passkey-get",
                                               "url": "https://example.com/", "options": get()]), as: UTF8.self)
        XCTAssertFalse(try JSONDecoder().decode(VaultPasskeyRequest.self, from: Data(json.utf8)).hasValidEnvelope, "Version")
        XCTAssertFalse(VaultPasskeyRequest(id: "not-a-uuid", mode: "passkey-get", url: "https://example.com/", options: get()).hasValidEnvelope)
        XCTAssertFalse(VaultPasskeyRequest(mode: "passkey-list", url: "https://example.com/", options: get()).hasValidEnvelope)
        XCTAssertFalse(VaultPasskeyRequest(mode: "login", url: "https://example.com/", options: get()).hasValidEnvelope)
        let longURL = "https://example.com/" + String(repeating: "a", count: 8192)
        XCTAssertFalse(request(url: longURL).hasValidEnvelope, "URL limit")
        let bigOptions = get(extra: #""padding":"\#(String(repeating: "a", count: 12_000))","#)
        XCTAssertFalse(request(options: bigOptions).hasValidEnvelope, "Options limit")
        XCTAssertFalse(request(options: bigOptions).isValid)
    }

    // MARK: HTTPS only

    func testOnlyAnExactHTTPSPageIsAccepted() {
        XCTAssertTrue(request().isValid)
        for url in ["http://example.com/login", "ftp://example.com/", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd",
                    "//example.com/login", "example.com/login", "", "https:///login", "https://", "https://user@example.com/login",
                    "https://user:pass@example.com/login"] {
            let value = request(url: url)
            XCTAssertFalse(value.isValid, url)
            XCTAssertEqual(rejection(value), .security, "\(url) is a SecurityError")
        }
    }

    func testAnHTTPPageIsRefusedForCreationToo() {
        let value = request("passkey-create", url: "http://example.com/signup")
        XCTAssertFalse(value.isValid)
        XCTAssertEqual(rejection(value), .security)
    }

    // MARK: The RP ID

    func testTheRPMustBeTheHostOrARegistrableParent() {
        XCTAssertTrue(request(url: "https://example.com/login", options: get(rp: "example.com")).isValid)
        XCTAssertTrue(request(url: "https://login.example.com/", options: get(rp: "example.com")).isValid, "A registrable parent")
        XCTAssertTrue(request(url: "https://login.example.com/", options: get(rp: nil)).isValid, "No rpId means the host")
        XCTAssertTrue(request("passkey-create", url: "https://a.b.example.com/", options: create(rp: "b.example.com")).isValid)
        for (url, rp) in [("https://example.com/", "other.example"), ("https://example.com/", "evil.example.com"),
                          ("https://example.com/", "login.example.com"), ("https://example.com.evil.test/", "example.com"),
                          ("https://notexample.test/", "example.com"), ("https://example.com/", "EXAMPLE.org"),
                          ("https://example.com/", "example.com.")] {
            let value = request(url: url, options: get(rp: rp))
            XCTAssertFalse(value.isValid, "\(url) vs \(rp)")
            XCTAssertEqual(rejection(value), .security, "\(url) vs \(rp)")
            XCTAssertFalse(request("passkey-create", url: url, options: create(rp: rp)).isValid, "Creation: \(url) vs \(rp)")
        }
    }

    func testAPublicSuffixIsNeverAnRP() {
        for (url, rp) in [("https://example.com/", "com"), ("https://example.co.uk/", "co.uk"), ("https://alice.github.io/", "github.io"),
                          ("https://example.com/", "com."), ("https://shop.example.com/", "com")] {
            let value = request(url: url, options: get(rp: rp))
            XCTAssertFalse(value.isValid, "\(url) vs \(rp)")
            XCTAssertEqual(rejection(value), .security, "\(url) vs \(rp)")
            XCTAssertFalse(request("passkey-create", url: url, options: create(rp: rp)).isValid, "Creation: \(url) vs \(rp)")
        }
        XCTAssertTrue(request(url: "https://alice.github.io/", options: get(rp: "alice.github.io")).isValid, "A site below a public suffix may use its own name")
    }

    // MARK: Options

    func testMalformedOptionsAreNotSupported() {
        let longChallenge = String(repeating: "A", count: 1400)
        for options in ["", "not json", "[]", "{}", #"{"publicKey":"x"}"#, #"{"publicKey":{}}"#, #"{"publicKey":{"challenge":5}}"#,
                        #"{"publicKey":{"challenge":"AAAA"}}"#, #"{"publicKey":{"challenge":"\#(longChallenge)"}}"#,
                        #"{"publicKey":{"challenge":"not base64!"}}"#, #"{"publicKey":{"challenge":""}}"#] {
            let value = request(options: options)
            XCTAssertFalse(value.isValid, options)
            XCTAssertEqual(rejection(value), .unsupported, options)
        }
        // Creation needs a user, a name, a handle and ES256.
        for options in [create().replacingOccurrences(of: #""user":{"id":"AQID","name":"demo-handle"},"#, with: ""),
                        create().replacingOccurrences(of: #""name":"demo-handle""#, with: #""name":5"#),
                        create().replacingOccurrences(of: #""alg":-7"#, with: #""alg":-257"#),
                        create().replacingOccurrences(of: #""pubKeyCredParams":[{"type":"public-key","alg":-7}],"#, with: "")] {
            XCTAssertFalse(request("passkey-create", options: options).isValid, options)
        }
    }

    func testUnsupportedExtensionsAndAttestationAreNotSupported() {
        XCTAssertTrue(request(options: get(extra: #""extensions":{"credProps":true},"#)).isValid)
        XCTAssertTrue(request(options: get(extra: #""attestation":"none","#)).isValid)
        for extra in [#""extensions":{"prf":{}},"#, #""extensions":{"largeBlob":{"support":"required"}},"#, #""attestation":"direct","#] {
            let value = request(options: get(extra: extra))
            XCTAssertFalse(value.isValid, extra)
            XCTAssertEqual(rejection(value), .unsupported, extra)
        }
    }

    func testTooManyOrOversizedCredentialIdsAreRefused() {
        let one = #"{"type":"public-key","id":"AQID"}"#
        let many = (0..<65).map { _ in one }.joined(separator: ",")
        XCTAssertFalse(request(options: get(extra: #""allowCredentials":[\#(many)],"#)).isValid)
        XCTAssertTrue(request(options: get(extra: #""allowCredentials":[\#(one)],"#)).isValid)
        XCTAssertFalse(request(options: get(extra: #""allowCredentials":[{"type":"secret","id":"AQID"}],"#)).isValid)
        XCTAssertFalse(request(options: get(extra: #""allowCredentials":[{"type":"public-key","id":"%%%"}],"#)).isValid)
    }

    // MARK: The origin

    func testTheOriginComesFromTheURLAndNeverFromTheOptions() throws {
        let claims = [#""origin":"https://evil.example","#, #""clientDataJSON":{"origin":"https://evil.example"},"#,
                      #""topOrigin":"https://evil.example","#]
        for extra in claims {
            let web = try XCTUnwrap(try? request(options: get(extra: extra)).web().get())
            XCTAssertEqual(web.origin, "https://example.com", extra)
            XCTAssertEqual(web.rpID, "example.com")
        }
        let port = try XCTUnwrap(try? request(url: "https://login.example.com:8443/a?b=c#d").web().get())
        XCTAssertEqual(port.origin, "https://login.example.com:8443", "Scheme, host and port only")
        // A request cannot name an RP that the URL does not allow, whatever else it claims.
        XCTAssertFalse(request(url: "https://example.com/", options: get(rp: "evil.example", extra: #""origin":"https://evil.example","#)).isValid)
    }

    func testTheCeremonyFormCarriesNoBrowserPanel() throws {
        let value = request("passkey-create")
        let form = value.ceremony
        XCTAssertEqual(form.mode, "passkey-create")
        XCTAssertEqual(form.url, value.url)
        XCTAssertNil(form.panel, "Conn has no tab for the panel to follow")
        XCTAssertEqual(form.id, value.id)
    }

    // MARK: Conditional sign-in

    private func wire(_ mode: String, conditional: Any?) throws -> Data {
        var object: [String: Any] = ["version": 1, "id": UUID().uuidString, "kind": "passkey", "mode": mode,
                                     "url": "https://example.com/login", "options": mode == "passkey-get" ? get() : create()]
        if let conditional { object["conditional"] = conditional }
        return try frame(object)
    }

    @MainActor func testConditionalSignInIsAcceptedAndNeverUnlocksOrTakesTheKeyboard() throws {
        let data = try wire("passkey-get", conditional: true)
        XCTAssertTrue(ChromeNativeHost.accepts(data, from: .conn))
        XCTAssertFalse(ChromeNativeHost.accepts(data, from: .chrome))
        let value = try JSONDecoder().decode(VaultPasskeyRequest.self, from: data)
        XCTAssertTrue(value.isConditional)
        XCTAssertTrue(value.hasValidEnvelope)
        XCTAssertTrue(value.isValid)
        XCTAssertTrue(value.ceremony.choose)
        XCTAssertEqual(value.ceremony.allowUnlock, false)
        XCTAssertEqual(value.ceremony.focusPanel, false)
        XCTAssertNil(value.ceremony.panel)
    }

    @MainActor func testConditionalCreationIsRefused() throws {
        let data = try wire("passkey-create", conditional: true)
        XCTAssertFalse(ChromeNativeHost.accepts(data, from: .conn))
        let value = try JSONDecoder().decode(VaultPasskeyRequest.self, from: data)
        XCTAssertFalse(value.isConditional)
        XCTAssertFalse(value.hasValidEnvelope)
        XCTAssertFalse(value.isValid)
        XCTAssertEqual(rejection(value), .unsupported)
        var payload = data
        XCTAssertThrowsError(try ConnectedAppRegistry.enabledFixture().fixtureConnection.decode(&payload))
    }

    @MainActor func testOmittedOrFalseConditionalKeepsTheExplicitCeremony() throws {
        for mode in ["passkey-get", "passkey-create"] {
            for conditional in [nil, false] as [Bool?] {
                let data = try wire(mode, conditional: conditional)
                XCTAssertTrue(ChromeNativeHost.accepts(data, from: .conn), mode)
                let value = try JSONDecoder().decode(VaultPasskeyRequest.self, from: data)
                XCTAssertFalse(value.isConditional, mode)
                XCTAssertTrue(value.isValid, mode)
                XCTAssertFalse(value.ceremony.choose, mode)
                XCTAssertEqual(value.ceremony.allowUnlock, true, mode)
                XCTAssertNil(value.ceremony.focusPanel, mode)
            }
        }
    }

    @MainActor func testConditionalMustBeABooleanAndUnknownFieldsStayRefused() throws {
        for value in ["true", 1, 0, NSNull(), [true], ["value": true]] as [Any] {
            let data = try wire("passkey-get", conditional: value)
            XCTAssertThrowsError(try JSONDecoder().decode(VaultPasskeyRequest.self, from: data), "\(value)")
            XCTAssertFalse(ChromeNativeHost.accepts(data, from: .conn), "\(value)")
        }
        for name in ["mediation", "Conditional", "allowUnlock", "focusPanel"] {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: try wire("passkey-get", conditional: true)) as? [String: Any])
            object[name] = true
            XCTAssertThrowsError(try JSONDecoder().decode(VaultPasskeyRequest.self, from: try frame(object)), name)
        }
    }

    // MARK: The reply

    func testFailureRepliesCarryTheWebAuthnErrorName() throws {
        let reply = ChromeFillResponse(id: UUID().uuidString, status: "error", message: "No.", error: "NotAllowedError")
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(reply)) as? [String: Any])
        XCTAssertEqual(object["status"] as? String, "error")
        XCTAssertEqual(object["error"] as? String, "NotAllowedError")
        XCTAssertNil(object["passkey"])
        // Chrome's own replies keep their shape: no `error` key appears.
        let chrome = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(
            ChromeFillResponse(id: UUID().uuidString, status: "ok", passkey: "{}"))) as? [String: Any])
        XCTAssertNil(chrome["error"])
        XCTAssertEqual(chrome["passkey"] as? String, "{}")
    }

    // MARK: The anchor (placement only)

    private func decode(anchor: Any?, key: String = "anchor") throws -> VaultPasskeyRequest {
        var object: [String: Any] = ["version": 1, "id": UUID().uuidString, "kind": "passkey", "mode": "passkey-get",
                                     "url": "https://example.com/login", "options": get()]
        if let anchor { object[key] = anchor }
        return try JSONDecoder().decode(VaultPasskeyRequest.self, from: frame(object))
    }

    @MainActor func testAValidAnchorIsReadAndTheRelayAcceptsIt() throws {
        let object: [String: Any] = ["x": 100, "y": 200.5, "width": 900, "height": 700]
        let decoded = try decode(anchor: object)
        XCTAssertEqual(decoded.anchor, VaultPasskeyAnchor(x: 100, y: 200.5, width: 900, height: 700))
        XCTAssertEqual(decoded.anchor?.rect, NSRect(x: 100, y: 200.5, width: 900, height: 700))
        var wire: [String: Any] = ["version": 1, "id": UUID().uuidString, "kind": "passkey", "mode": "passkey-get",
                                   "url": "https://example.com/login", "options": get()]
        wire["anchor"] = object
        XCTAssertTrue(ChromeNativeHost.accepts(try frame(wire), from: .conn))
        XCTAssertFalse(ChromeNativeHost.accepts(try frame(wire), from: .chrome))
        XCTAssertNil(try decode(anchor: nil).anchor, "The anchor is optional")
    }

    @MainActor func testAnInvalidAnchorIsDroppedAndNeverRefusesTheRequest() throws {
        let bad: [Any] = [
            ["x": 0, "y": 0, "width": 0, "height": 100],
            ["x": 0, "y": 0, "width": 100, "height": -1],
            ["x": 1e12, "y": 0, "width": 100, "height": 100],
            ["x": 0, "y": -1e12, "width": 100, "height": 100],
            ["x": 0, "y": 0, "width": 100],
            ["x": "0", "y": 0, "width": 100, "height": 100],
            ["x": 0, "y": 0, "width": 100, "height": 100, "scale": 2],
            [1, 2, 3, 4], "top-right", 7, NSNull(),
        ]
        for anchor in bad {
            let decoded = try decode(anchor: anchor)
            XCTAssertNil(decoded.anchor, "\(anchor)")
            XCTAssertTrue(decoded.hasValidEnvelope, "A bad anchor changes no security decision: \(anchor)")
            XCTAssertTrue(decoded.isValid, "\(anchor)")
        }
        // JSON has no NaN or infinity, but the type refuses them for any other caller.
        for value in [Double.nan, .infinity, -.infinity] {
            XCTAssertFalse(VaultPasskeyAnchor(x: value, y: 0, width: 10, height: 10).isValid)
            XCTAssertFalse(VaultPasskeyAnchor(x: 0, y: 0, width: value, height: 10).isValid)
            XCTAssertNil(VaultPasskeyRequest(mode: "passkey-get", url: "https://example.com/login", options: get(),
                anchor: VaultPasskeyAnchor(x: 0, y: 0, width: 10, height: value)).anchor)
        }
    }

    @MainActor func testTheAnchorChangesNoCheckAndAnUnknownTopLevelFieldIsStillRefused() throws {
        let anchored = try decode(anchor: ["x": 0, "y": 0, "width": 800, "height": 600])
        let plain = try decode(anchor: nil)
        XCTAssertEqual(anchored.hasValidEnvelope, plain.hasValidEnvelope)
        XCTAssertEqual(anchored.ceremony.url, plain.ceremony.url)
        XCTAssertNil(anchored.ceremony.panel, "The anchor never becomes Chrome's panel geometry")
        XCTAssertThrowsError(try decode(anchor: ["x": 0, "y": 0, "width": 800, "height": 600], key: "origin"))
        // A hostile page URL stays refused whatever the anchor says.
        let http = VaultPasskeyRequest(mode: "passkey-get", url: "http://example.com/login", options: get(),
                                       anchor: VaultPasskeyAnchor(x: 0, y: 0, width: 800, height: 600))
        XCTAssertEqual(rejection(http), .security)
    }

    // MARK: Where the panel goes

    private let primary = ConnPasskeyPlacement.Screen(frame: NSRect(x: 0, y: 0, width: 1512, height: 982),
                                                       visibleFrame: NSRect(x: 0, y: 0, width: 1512, height: 944))
    private let right = ConnPasskeyPlacement.Screen(frame: NSRect(x: 1512, y: -200, width: 2560, height: 1440),
                                                     visibleFrame: NSRect(x: 1512, y: -200, width: 2560, height: 1415))
    private let size = CGSize(width: 360, height: 220)

    func testThePanelSitsTwelvePointsInFromTheAnchorsTopRight() throws {
        let anchor = VaultPasskeyAnchor(x: 100, y: 100, width: 1000, height: 700)
        let frame = try XCTUnwrap(ConnPasskeyPlacement.frame(anchor: anchor, size: size, screens: [primary]))
        XCTAssertEqual(frame, NSRect(x: 1100 - 12 - 360, y: 800 - 12 - 220, width: 360, height: 220))
    }

    func testPlacementUsesTheDisplayThatHoldsTheAnchorAndClampsToItsVisibleFrame() throws {
        // Secondary display with negative y, anchor flush to its top-right.
        let wide = VaultPasskeyAnchor(x: 1512, y: -200, width: 2560, height: 1440)
        let frame = try XCTUnwrap(ConnPasskeyPlacement.frame(anchor: wide, size: size, screens: [primary, right]))
        // The menu bar (25 pt) is inside the visible frame, so the panel stops at its top.
        XCTAssertEqual(frame.maxX, 4072 - 12)
        XCTAssertEqual(frame.maxY, 1215 - 0, "Clamped under the menu bar, not 12 pt in from the full frame")
        // A window half off the left edge: the panel stays on screen.
        let off = VaultPasskeyAnchor(x: -900, y: 50, width: 1000, height: 700)
        let left = try XCTUnwrap(ConnPasskeyPlacement.frame(anchor: off, size: size, screens: [primary]))
        XCTAssertGreaterThanOrEqual(left.minX, 0)
        XCTAssertEqual(left.minX, 0)
        // An anchor taller than the screen: the top clamps under the menu bar.
        let tall = VaultPasskeyAnchor(x: 0, y: -400, width: 1400, height: 1800)
        let top = try XCTUnwrap(ConnPasskeyPlacement.frame(anchor: tall, size: size, screens: [primary]))
        XCTAssertEqual(top.maxY, 944)
        XCTAssertEqual(top.maxX, 1400 - 12)
        // The display with the larger share of the anchor wins.
        let straddle = VaultPasskeyAnchor(x: 1000, y: 100, width: 1200, height: 600)
        let both = try XCTUnwrap(ConnPasskeyPlacement.frame(anchor: straddle, size: size, screens: [primary, right]))
        XCTAssertGreaterThanOrEqual(both.minX, 1512, "Most of the anchor is on the right display")
    }

    func testNoAnchorOrAnAnchorOffEveryScreenFallsBackToTodaysPlacement() {
        XCTAssertNil(ConnPasskeyPlacement.frame(anchor: nil, size: size, screens: [primary]))
        let away = VaultPasskeyAnchor(x: 9000, y: 9000, width: 500, height: 500)
        XCTAssertNil(ConnPasskeyPlacement.frame(anchor: away, size: size, screens: [primary, right]))
        let touching = VaultPasskeyAnchor(x: 1512 + 5000, y: 0, width: 10, height: 10)
        XCTAssertNil(ConnPasskeyPlacement.frame(anchor: touching, size: size, screens: [primary]))
        // Edge contact is not an intersection.
        let edge = VaultPasskeyAnchor(x: 1512, y: 100, width: 300, height: 300)
        XCTAssertNil(ConnPasskeyPlacement.frame(anchor: edge, size: size, screens: [primary]))
        XCTAssertNil(ConnPasskeyPlacement.frame(anchor: VaultPasskeyAnchor(x: 0, y: 0, width: 0, height: 10), size: size, screens: [primary]))
        XCTAssertNil(ConnPasskeyPlacement.frame(anchor: VaultPasskeyAnchor(x: 0, y: 0, width: 100, height: 100), size: size, screens: []))
    }

    func testPlacementRoundsToWholePointsAndNeverExceedsTheVisibleFrame() throws {
        let anchor = VaultPasskeyAnchor(x: 10.3, y: 20.4, width: 800.2, height: 600.6)
        let frame = try XCTUnwrap(ConnPasskeyPlacement.frame(anchor: anchor, size: size, screens: [primary]))
        XCTAssertEqual(frame.minX, frame.minX.rounded())
        XCTAssertEqual(frame.minY, frame.minY.rounded())
        let tiny = ConnPasskeyPlacement.Screen(frame: NSRect(x: 0, y: 0, width: 300, height: 200),
                                                visibleFrame: NSRect(x: 0, y: 0, width: 300, height: 180))
        let squeezed = try XCTUnwrap(ConnPasskeyPlacement.frame(anchor: VaultPasskeyAnchor(x: 0, y: 0, width: 300, height: 200),
                                                                 size: size, screens: [tiny]))
        XCTAssertEqual(squeezed.size, size, "The panel keeps its size")
        XCTAssertEqual(squeezed.minX, 0, "The left edge stays in view")
        XCTAssertEqual(squeezed.maxY, tiny.visibleFrame.maxY, "The top edge stays in view")
    }

    /// Encodes a request the way Conn sends it.
    private struct Wire: Encodable {
        let version = 1, id: String, kind: String, mode: String, url: String, options: String
        init(_ request: VaultPasskeyRequest) {
            id = request.id; kind = request.kind; mode = request.mode; url = request.url; options = request.options
        }
    }
}
