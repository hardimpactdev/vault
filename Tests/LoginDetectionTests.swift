import XCTest
import WebKit
#if os(macOS)
import AppKit
#else
import UIKit
#endif

@MainActor
final class LoginDetectionTests: XCTestCase, WKNavigationDelegate {
    private let pageLoaded = XCTestExpectation(description: "Login fixture page loaded")

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        pageLoaded.fulfill()
    }

    func testPublicDOMFixturesAndLoginFlow() async throws {
        let bundle = Bundle(for: Self.self)
        let directory = try XCTUnwrap(bundle.url(forResource: "Fixtures", withExtension: nil))
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        var fixtures: [String: String] = [:]
        for file in files where file.pathExtension == "html" {
            fixtures[file.deletingPathExtension().lastPathComponent] = try String(contentsOf: file, encoding: .utf8)
        }
        func script(_ name: String) throws -> String {
            try String(contentsOf: XCTUnwrap(bundle.url(forResource: name, withExtension: "js")), encoding: .utf8)
        }
        let modules = ["detector", "form-policy", "submit-guard", "card-plan", "fill-plan", "auto-submit", "fill-executor"]
        var fields = try script("fields")
        for name in modules {
            fields = fields.replacingOccurrences(of: "import \"./\(name).js\";", with: try script(name))
        }
        fields = fields.replacingOccurrences(of: "export function pageFields", with: "globalThis.__vaultPageFields = function pageFields")
        let harness = try String(contentsOf: directory.appendingPathComponent("fixture-tests.js"), encoding: .utf8)
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.userContentController.addUserScript(WKUserScript(
            source: fields + ";\n" + harness, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
        #if os(macOS)
        let size = CGSize(width: 800, height: 700)
        #else
        let size = UIDevice.current.userInterfaceIdiom == .pad ? CGSize(width: 834, height: 700) : CGSize(width: 393, height: 700)
        #endif
        let webView = WKWebView(frame: CGRect(origin: .zero, size: size), configuration: configuration)
        #if os(macOS)
        let window = NSWindow(contentRect: CGRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentView = webView
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
        defer { window.orderOut(nil) }
        #else
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let previousWindow = scene.windows.first(where: \.isKeyWindow)
        let window = UIWindow(windowScene: scene)
        let controller = UIViewController()
        controller.view.addSubview(webView)
        window.rootViewController = controller
        window.makeKeyAndVisible()
        defer { window.isHidden = true; previousWindow?.makeKey() }
        #endif
        // A cold simulator can take several seconds to launch WebContent. Wait
        // for the navigation that injects the harness at document end.
        webView.navigationDelegate = self
        webView.loadHTMLString("<!doctype html><html><head><meta name=viewport content='width=device-width,initial-scale=1'></head><body></body></html>", baseURL: URL(string: "https://example.com/login"))
        guard await XCTWaiter.fulfillment(of: [pageLoaded], timeout: 60) == .completed else {
            return XCTFail("WebKit did not finish loading the login fixture page")
        }
        webView.navigationDelegate = nil
        guard try await webView.evaluateJavaScript("typeof runDetectionFixtures === 'function'") as? Bool == true else {
            return XCTFail("Login fixture script was missing after page load")
        }
        let result = try await webView.callAsyncJavaScript("return await runDetectionFixtures(fixtures, inlineSource).catch(error => ({failure: error.message, stack: error.stack}));",
            arguments: ["fixtures": fixtures, "inlineSource": try script("inline")], in: nil, contentWorld: .page)
        if let failure = result as? [String: String] { XCTFail("\(failure)"); return }
        let passed = try XCTUnwrap(result as? [String])
        XCTAssertEqual(passed.count, 71)
        XCTAssertTrue(passed.contains("class-names"))
        XCTAssertTrue(passed.contains("class-name-hints"))
        XCTAssertTrue(passed.contains("card-sections"))
        XCTAssertTrue(passed.contains("identifier-password-otp-flow"))
        XCTAssertTrue(passed.contains("iframe-boundaries"))
        XCTAssertTrue(passed.contains("step2-account-chip"))
        XCTAssertTrue(passed.contains("step2-account-text"))
        XCTAssertTrue(passed.contains("submit-split-otp"))
        XCTAssertTrue(passed.contains("otp-delayed-submit"))
        XCTAssertTrue(passed.contains("card-card-checkout"))
        XCTAssertTrue(passed.contains("card-inline-picker"))
        XCTAssertTrue(passed.contains("method-less-spa"))
        XCTAssertTrue(passed.contains("method-less-get-guard"))
        XCTAssertTrue(passed.contains("card-card-unlabelled"))
        XCTAssertTrue(passed.contains("card-real-world-names"))
        XCTAssertTrue(passed.contains("card-clobbered-hidden"))
        let pickerHTML = try String(contentsOf: XCTUnwrap(bundle.url(forResource: "picker", withExtension: "html")), encoding: .utf8)
        for dark in [false, true] {
            #if os(macOS)
            webView.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            #else
            webView.overrideUserInterfaceStyle = dark ? .dark : .light
            #endif
            for name in ["upcloud", "cloudflare", "cloudflare-otp", "cloudflare-public-otp", "laravel", "split-otp", "shadow", "no-form", "card-checkout", "card-labels", "card-unlabelled", "card-combined", "step2-match", "step2-no-match"] {
                _ = try await webView.callAsyncJavaScript("await renderInlineFixture(html, inlineSource, pickerHTML, pickerScript, scheme);",
                    arguments: ["html": fixtures[name]!, "inlineSource": try script("inline"), "pickerHTML": pickerHTML, "pickerScript": try script("picker"), "scheme": dark ? "dark" : "light"],
                    in: nil, contentWorld: .page)
                let snapshot = WKSnapshotConfiguration()
                snapshot.afterScreenUpdates = false
                let image = try await webView.takeSnapshot(configuration: snapshot)
                let attachment = XCTAttachment(image: image)
                attachment.name = "login-\(name)-\(dark ? "dark" : "light")"
                attachment.lifetime = .keepAlways
                add(attachment)
            }
        }
    }
}
