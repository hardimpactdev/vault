import SwiftUI
import WebKit

@MainActor enum StudioWebState {
    static var latest = [String: UUID]()
    static var ready = Set<UUID>()
    static func isReady(_ key: String) -> Bool { latest[key].map { ready.contains($0) } ?? false }
}

/// Runs the extension's actual HTML/CSS/JS with an in-memory Chrome API adapter.
/// No extension, native host, persistent website storage or remote navigation is used.
struct StudioWebPreview: NSViewRepresentable {
    let surface: StudioSurface
    let state: String

    func makeCoordinator() -> Coordinator { Coordinator(key: surface.id + "|" + state, expectedText: expectedText) }
    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        StudioWebState.latest[context.coordinator.key] = context.coordinator.token
        configuration.websiteDataStore = .nonPersistent()
        configuration.userContentController.addUserScript(WKUserScript(source: adapter, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        configuration.userContentController.add(context.coordinator, name: "studioReady")
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = context.coordinator
        if let root = Bundle.main.resourceURL,
           let source = surface.sources.first(where: { $0.hasSuffix(".html") }) {
            let url = surface.id == "extension-inline" ? root.appendingPathComponent("Web/context.html")
                : surface.id == "extension-card-inline" ? root.appendingPathComponent("Web/checkout.html")
                // Safari's popup is bundled as a checked copy; see Scripts/studio.py --sync-fixtures.
                : surface.id == "safari-setup" ? root.appendingPathComponent("Web/safari/setup.html")
                : root.appendingPathComponent("ChromeExtension/" + URL(fileURLWithPath: source).lastPathComponent)
            context.coordinator.root = root
            let rules = #"[{"trigger":{"url-filter":"^https?://"},"action":{"type":"block"}}]"#
            WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "VaultStudioLocalOnly", encodedContentRuleList: rules) { list, error in
                guard let list, error == nil else { print("STUDIO_WEB_ERROR|content-rules"); return }
                view.configuration.userContentController.add(list)
                view.loadFileURL(url, allowingReadAccessTo: root)
            }
        }
        return view
    }
    func updateNSView(_ view: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKNavigationDelegate, WKScriptMessageHandler {
        var root: URL?
        let key: String
        let token = UUID()
        let expectedText: String
        init(key: String, expectedText: String) { self.key = key; self.expectedText = expectedText }
        func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
            guard message.body as? String == "ready" else { return }
            StudioWebState.ready.insert(token)
        }
        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            // Navigation can finish while the extension still shows Loading….
            // Wait for this instance's fixture content, including async messages.
            Task { @MainActor [weak webView] in
                let literal = String(data: try! JSONSerialization.data(withJSONObject: expectedText, options: .fragmentsAllowed), encoding: .utf8)!
                for _ in 0..<100 {
                    if StudioWebState.ready.contains(token) { return }
                    guard let webView else { return }
                    if (try? await webView.evaluateJavaScript("document.body.innerText.includes(\(literal))")) as? Bool == true {
                        StudioWebState.ready.insert(token)
                        print("STUDIO_WEB_READY|\(key)|fixture-content"); fflush(stdout)
                        return
                    }
                    try? await Task.sleep(for: .milliseconds(50))
                }
                print("STUDIO_WEB_ERROR|\(key)|fixture-content-timeout"); fflush(stdout)
            }
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            print("STUDIO_WEB_ERROR|\((error as NSError).domain)|\((error as NSError).code)")
            fflush(stdout)
        }
        func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
            print("STUDIO_WEB_ERROR|process-terminated")
            fflush(stdout)
        }
        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            let url = navigationAction.request.url
            let allowed = url?.isFileURL == true && url!.standardizedFileURL.path.hasPrefix((root?.path ?? "") + "/")
            if !allowed { print("STUDIO_WEB_BLOCKED|\(url?.scheme ?? "none")"); fflush(stdout) }
            decisionHandler(allowed ? .allow : .cancel)
        }
    }

    private var expectedText: String {
        switch surface.id {
        case "extension-popup": return state == "enabled" ? "Suggestions are enabled." : "Show saved logins"
        case "extension-setup": return state == "connected" ? "Connected to Vault on this Mac." : "Public fixture: Mac connection unavailable."
        case "extension-status": return "Vault Studio · public fixture"
        case "safari-setup": return "Check connection"
        case "extension-card-inline":
            return ["matches": "Personal Visa", "locked": "Unlock Vault", "empty": "No card in Vault.",
                "filled": "Card filled from Vault."][state]!
        default:
            return ["matches": "GitHub", "locked": "Unlock Vault", "empty": "No matching login.",
                "error": "Vault could not connect. Try again.", "save-new": "Save login", "save-update": "Update GitHub",
                "saved": "Saved in Vault", "disconnected": "Connection interrupted."][state]!
        }
    }

    private var adapter: String {
        let messages: [String: [String: Any]] = [
            "matches": ["status": "suggestions", "suggestions": [["id": "public", "name": "GitHub", "username": "demo@example.com"]], "passwordTools": true],
            "locked": ["status": "locked"],
            "empty": ["status": "suggestions", "suggestions": []],
            "error": ["status": "error", "message": "Vault could not connect. Try again."],
            "save-new": ["status": "save-review", "website": "example.invalid", "canCreate": true, "username": "demo@example.com"],
            "save-update": ["status": "save-review", "website": "github.com", "canCreate": false, "suggestions": [["id": "public", "name": "GitHub", "username": "demo@example.com"]]],
            "saved": ["status": "saved"]
        ]
        // Public demo cards. Rows carry only the name and masked summary, as the app sends them.
        let cards: [String: Any] = ["status": "suggestions", "mode": "card", "suggestions": [
            ["id": "public-visa", "name": "Personal Visa", "username": "Visa · •••• 4242 · 09/28"],
            ["id": "public-amex", "name": "Business Amex", "username": "Amex · •••• 0005 · 03/29"],
            ["id": "public-mastercard", "name": "Travel Mastercard", "username": "Mastercard · •••• 4444 · 11/27"]]]
        let cardMessages: [String: [String: Any]] = ["matches": cards, "filled": cards, "locked": ["status": "locked"],
            "empty": ["status": "suggestions", "mode": "card", "suggestions": []]]
        let card = surface.id == "extension-card-inline"
        let initial = (card ? cardMessages[state] : messages[state]) ?? ["status": "locked"]
        let json = String(data: try! JSONSerialization.data(withJSONObject: initial), encoding: .utf8)!
        let config: [String: Any] = ["state": state, "initial": try! JSONSerialization.jsonObject(with: Data(json.utf8)),
            "suggestions": card ? cards : messages["matches"]!, "expectedText": expectedText]
        let configuration = String(decoding: try! JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), as: UTF8.self)
        let url = Bundle.main.resourceURL!.appendingPathComponent("Web/adapter.js")
        return "const studioFixture = \(configuration);\n" + (try! String(contentsOf: url, encoding: .utf8))
    }
}
