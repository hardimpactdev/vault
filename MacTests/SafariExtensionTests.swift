import XCTest
import AppKit
import BitwardenSdk
import WebKit
@testable import Vault

/// The shipped Safari extension in WebKit's own extension runtime, with the real broker behind
/// its native messages. Pages are simulated responses for public example addresses; nothing
/// reaches the network. Safari itself, its permission prompts and its toolbar are not covered.
@MainActor final class SafariExtensionTests: XCTestCase {
    private static let site = "https://a.example"
    /// Another site, another port, and an address that Safari hides from the extension.
    private static let away = ["https://b.example/help", "https://a.example:8443/help", "http://a.example/help"]

    private final class Page: WKWebView {
        // The test app is not always in front; a press must reach the page at once.
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    }
    private final class Tab: NSObject, WKWebExtensionTab {
        let page: Page
        weak var owner: Window?
        init(page: Page) { self.page = page }
        func webView(for context: WKWebExtensionContext) -> WKWebView? { page }
        func window(for context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { owner }
        func url(for context: WKWebExtensionContext) -> URL? { page.url }
        func isLoadingComplete(for context: WKWebExtensionContext) -> Bool { !page.isLoading }
        func isSelected(for context: WKWebExtensionContext) -> Bool { true }
    }
    /// One browser window with one tab, so every tab is active and visible.
    private final class Window: NSObject, WKWebExtensionWindow {
        let tab: Tab, window: NSWindow
        init(tab: Tab, at origin: NSPoint) {
            self.tab = tab
            window = NSWindow(contentRect: NSRect(origin: origin, size: tab.page.frame.size), styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            super.init()
            tab.owner = self
            window.contentView = tab.page
            window.orderFrontRegardless()
        }
        func tabs(for context: WKWebExtensionContext) -> [any WKWebExtensionTab] { [tab] }
        func activeTab(for context: WKWebExtensionContext) -> (any WKWebExtensionTab)? { tab }
        func windowType(for context: WKWebExtensionContext) -> WKWebExtension.WindowType { .normal }
        func windowState(for context: WKWebExtensionContext) -> WKWebExtension.WindowState { .normal }
        func isPrivate(for context: WKWebExtensionContext) -> Bool { false }
        func frame(for context: WKWebExtensionContext) -> CGRect { window.frame }
    }
    /// The browser around the extension: windows, and native messages that go to the broker.
    private final class Browser: NSObject, WKWebExtensionControllerDelegate, WKNavigationDelegate {
        let controller = WKWebExtensionController(configuration: .nonPersistent()), broker: SafariCredentialBroker
        var windows: [Window] = [], observations: [NSKeyValueObservation] = []
        var log: [(request: SafariFillRequest, response: SafariFillResponse)] = []
        /// Fails the next typed name before the broker sees it: as an answer, or as no answer.
        enum Failure { case answer, transport }
        var failNextName: Failure?
        init(broker: SafariCredentialBroker) { self.broker = broker; super.init(); controller.delegate = self }
        func open() -> Tab {
            let configuration = WKWebViewConfiguration()
            configuration.webExtensionController = controller
            let tab = Tab(page: Page(frame: NSRect(x: 0, y: 0, width: 600, height: 420), configuration: configuration))
            tab.page.navigationDelegate = self
            windows.append(Window(tab: tab, at: NSPoint(x: 80 + 640 * windows.count, y: 200)))
            controller.didOpenWindow(windows.last!); controller.didOpenTab(tab)
            observations.append(tab.page.observe(\.url) { [weak self] page, _ in
                MainActor.assumeIsolated { self?.controller.didChangeTabProperties(.URL, for: tab) }
            })
            observations.append(tab.page.observe(\.isLoading) { [weak self] page, _ in
                MainActor.assumeIsolated { self?.controller.didChangeTabProperties(.loading, for: tab) }
            })
            return tab
        }
        /// Only the test's own pages load. What a page sends starts, but never leaves the Mac. The
        /// next page of a script, `/next`, is there after a moment.
        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
            guard action.targetFrame?.isMainFrame != false else { return .allow }
            if let url = action.request.url, url.path == "/next", url != simulated {
                Task { @MainActor in
                    try? await Task.sleep(for: .milliseconds(200))
                    guard webView.url?.path.hasPrefix("/login") == true else { return }
                    simulated = url
                    webView.loadSimulatedRequest(URLRequest(url: url), responseHTML: next)
                }
                return .cancel
            }
            return action.navigationType == .backForward || action.request.url == simulated ? .allow : .cancel
        }
        var simulated: URL?, next = "<!doctype html><title>next</title>"
        func webExtensionController(_ controller: WKWebExtensionController, openWindowsFor context: WKWebExtensionContext) -> [any WKWebExtensionWindow] { windows }
        func webExtensionController(_ controller: WKWebExtensionController, focusedWindowFor context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { windows.last }
        func webExtensionController(_ controller: WKWebExtensionController, sendMessage message: Any, toApplicationWithIdentifier identifier: String?,
                                    for context: WKWebExtensionContext, replyHandler: @escaping (Any?, (any Error)?) -> Void) {
            // What SafariWebExtensionHandler does with the message.
            guard let data = try? JSONSerialization.data(withJSONObject: message), let request = try? JSONDecoder().decode(SafariFillRequest.self, from: data) else {
                replyHandler(["status": "error"], nil); return
            }
            if let failure = failNextName, request.action == "remember-username", request.username?.isEmpty == false {
                failNextName = nil
                let response = SafariFillResponse(id: request.id, status: "error", message: "Public failure")
                log.append((request, response))
                if failure == .answer { replyHandler(try? JSONSerialization.jsonObject(with: JSONEncoder().encode(response)), nil) }
                else { replyHandler(nil, CocoaError(.xpcConnectionInterrupted)) }
                return
            }
            Task { @MainActor in
                let response = await broker.handle(request)
                log.append((request, response))
                replyHandler(try? JSONSerialization.jsonObject(with: JSONEncoder().encode(response)), nil)
            }
        }
        func close() { observations.removeAll(); windows.forEach { $0.window.orderOut(nil) }; windows.removeAll() }
    }

    private static let user = "<input name=email autocomplete=username style='display:block;width:320px;height:36px'>"
    private static let secret = "<input type=password autocomplete=current-password autofocus style='display:block;width:320px;height:36px'>"
    private func login(_ script: String = "") -> String {
        "<!doctype html><title>login</title><body style='margin:20px'><form method=post action=/session>\(Self.user)<button>Next</button></form><script>\(script)</script>"
    }
    private func password() -> String { "<!doctype html><title>password</title><body style='margin:20px'><form method=post action=/session>\(Self.secret)</form>" }

    private func until(_ what: String, seconds: Double = 8, _ condition: () -> Bool) async throws {
        let end = ContinuousClock.now + .seconds(seconds)
        while !condition() {
            guard ContinuousClock.now < end else { XCTFail("Timed out: " + what); throw CancellationError() }
            try await Task.sleep(for: .milliseconds(30))
        }
    }
    private func visit(_ tab: Tab, _ address: String, _ html: String) async throws {
        (tab.page.navigationDelegate as? Browser)?.simulated = URL(string: address)
        tab.page.loadSimulatedRequest(URLRequest(url: URL(string: address)!), responseHTML: html)
        try await until(address) { tab.page.url?.absoluteString == address && !tab.page.isLoading }
    }
    private func type(_ text: String, in tab: Tab) async throws {
        let window = try XCTUnwrap(tab.owner?.window)
        window.makeFirstResponder(tab.page)
        _ = try await tab.page.evaluateJavaScript("document.querySelector('[name=email]').focus(); 0")
        for character in text { key(String(character), in: window) }
        for _ in 0..<100 where try await tab.page.evaluateJavaScript("document.querySelector('[name=email]').value") as? String != text { try await Task.sleep(for: .milliseconds(20)) }
        key("\r", in: window)
    }
    private func key(_ text: String, in window: NSWindow) {
        for kind in [NSEvent.EventType.keyDown, .keyUp] {
            window.sendEvent(NSEvent.keyEvent(with: kind, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                context: nil, characters: text, charactersIgnoringModifiers: text, isARepeat: false, keyCode: text == "\r" ? 36 : 0)!)
        }
    }
    private func press(_ point: NSPoint, in tab: Tab) throws {
        let window = try XCTUnwrap(tab.owner?.window)
        let place = tab.page.convert(NSPoint(x: point.x, y: tab.page.isFlipped ? point.y : tab.page.bounds.height - point.y), to: nil)
        for kind in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
            window.sendEvent(NSEvent.mouseEvent(with: kind, location: place, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                context: nil, eventNumber: 1, clickCount: 1, pressure: 1)!)
        }
    }
    /// Opens a page with a focused password field and returns the picker's own list.
    private func passwordList(_ browser: Browser, _ tab: Tab, path: String = "/password") async throws -> SafariFillResponse {
        let before = browser.log.count
        try await visit(tab, Self.site + path, password())
        try await until("password list at " + path) { browser.log.dropFirst(before).contains { $0.request.action == "list" && $0.request.field == "password" } }
        return try XCTUnwrap(browser.log.dropFirst(before).last { $0.request.action == "list" }?.response)
    }

    private func browser(_ vault: VaultSession) async throws -> Browser {
        vault.items = (1...3).map { index in
            VaultItem(id: String(format: "00000000-0000-0000-0000-%012d", index), name: "Public \(index)", username: "public\(index)", password: "public-password-\(index)",
                notes: nil, uris: [LoginUriView(uri: Self.site, match: nil, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        }
        vault.isUnlocked = true
        let browser = Browser(broker: SafariCredentialBroker(vault: vault))
        // The files packaged in the app. Loading the bundle itself needs a signed build.
        let resources = try XCTUnwrap(Bundle.main.builtInPlugInsURL).absoluteURL.appendingPathComponent("VaultSafariMac.appex/Contents/Resources", isDirectory: true)
        let context = WKWebExtensionContext(for: try await WKWebExtension(resourceBaseURL: resources))
        XCTAssertEqual(context.errors.map(\.localizedDescription), [])
        for permission in context.webExtension.requestedPermissions { context.setPermissionStatus(.grantedExplicitly, for: permission) }
        for pattern in context.webExtension.allRequestedMatchPatterns { context.setPermissionStatus(.grantedExplicitly, for: pattern) }
        try browser.controller.load(context)
        try await context.loadBackgroundContent()
        return browser
    }

    /// Only what the browser really sends by POST, or a page that moves on by itself, is a step 1.
    func testOnlyAGenuineSubmissionIsRecordedInTheShippedExtension() async throws {
        let vault = isolatedVaultSession(); defer { vault.lock() }
        let browser = try await browser(vault); defer { browser.close() }
        let tab = browser.open(), start = "const f = document.querySelector('form'), i = f.elements.email, b = document.querySelector('button');"
        let cover = "i.style.display = 'none'; i.insertAdjacentHTML('afterend', '<input type=password>'); i.nextElementSibling.focus();"
        let cases: [(name: String, attributes: String, script: String, recorded: Bool)] = [
            ("POST", "method=post action=/session", "", true),
            ("no method", "action=/session", "", false),
            ("invalid method", "method=put action=/session", "", false),
            ("changed to GET", "method=post action=/session", "f.addEventListener('submit', () => { f.method = 'get' })", false),
            ("no method, step 2 shown but not cancelled", "action=/session", "f.addEventListener('submit', () => { \(cover) })", false),
            ("POST, step 2 shown, then changed to GET", "method=post action=/session", "f.addEventListener('submit', () => { \(cover) f.method = 'get' })", false),
            ("no method, step 2 shown and cancelled", "action=/session", "f.addEventListener('submit', e => { \(cover) e.preventDefault() })", true),
            ("sent by a script by GET", "action=/session", "f.addEventListener('submit', e => { e.preventDefault(); i.name = 'login'; i.disabled = true; const c = document.createElement('input'); c.type = 'hidden'; c.name = 'user'; c.value = i.value; f.append(c); f.submit() })", false),
            ("GET only while a script sends it", "method=post action=/session", "f.addEventListener('submit', e => { e.preventDefault(); f.method = 'get'; f.submit(); f.method = 'post' })", false),
            ("another form by GET", "method=post action=/session", "f.addEventListener('submit', e => { e.preventDefault(); const g = document.createElement('form'); g.action = '/other'; g.innerHTML = '<input type=hidden name=q value=1>'; document.body.append(g); g.submit() })", false),
            ("GET, method restored in a microtask", "method=post action=/session", "f.addEventListener('submit', e => { if (e.submitter) { e.preventDefault(); f.requestSubmit(); return } f.method = 'get'; queueMicrotask(() => { f.method = 'post' }) })", false),
            ("a form that is removed at once by GET", "method=post action=/session", "f.addEventListener('submit', e => { e.preventDefault(); const g = document.createElement('form'); g.action = '/other'; g.innerHTML = '<input type=hidden name=q>'; g.q.value = i.value; document.body.append(g); g.submit(); g.remove() })", false),
            ("React action without a method", "action=\"javascript:throw new Error('React form unexpectedly submitted.')\"", "", false),
            ("required box unchecked, POST into another frame", "method=post action=/session target=sink", "f.insertAdjacentHTML('beforebegin', '<iframe name=sink hidden></iframe>'); b.insertAdjacentHTML('beforebegin', '<input type=checkbox required>')", false),
            ("Next disables itself and shows step 2, no method", "action=/session", "b.addEventListener('click', () => { b.disabled = true; \(cover) })", true),
            ("no method, sent by a script into a hidden frame, step 2", "action=/session target=sink", "f.insertAdjacentHTML('beforebegin', '<iframe name=sink hidden></iframe>'); f.addEventListener('submit', e => { e.preventDefault(); \(cover) })", false),
            ("POST to an address with the name in its query", "method=post action=/session", "f.addEventListener('submit', () => { f.action = '/session?login_hint=' + i.value })", true),
            ("changed to POST by a window handler", "action=/session", "addEventListener('submit', e => { e.target.method = 'post' })", true),
            ("changed to GET by a window handler", "method=post action=/session", "addEventListener('submit', e => { e.target.method = 'get' })", false),
            ("POST, hidden while busy, then changed to GET and sent", "method=post action=/session", "f.addEventListener('submit', e => { e.preventDefault(); f.style.display = 'none'; setTimeout(() => { f.method = 'get'; f.submit() }, 300) })", false),
            ("sent by a script by POST", "method=post action=/session", "f.addEventListener('submit', e => { e.preventDefault(); f.submit() })", true),
            ("a script navigates at once", "action=/session", "f.addEventListener('submit', e => { e.preventDefault(); location.href = '/next' })", true),
            ("a new route, then sent by GET", "action=/session", "f.addEventListener('submit', e => { e.preventDefault(); history.replaceState({}, '', '/busy'); setTimeout(() => f.submit(), 200) })", false),
            ("only a new route", "action=/session", "f.addEventListener('submit', e => { e.preventDefault(); history.pushState({}, '', '/busy') })", false),
            ("a new route, then step 2", "action=/session", "f.addEventListener('submit', e => { e.preventDefault(); history.pushState({}, '', '/busy'); setTimeout(() => { \(cover) }, 200) })", true),
            ("sent into a blank frame by GET, target restored, step 2", "action=/session", "f.insertAdjacentHTML('beforebegin', '<iframe name=sink hidden></iframe>'); f.addEventListener('submit', e => { e.preventDefault(); f.target = 'sink'; f.submit(); f.target = ''; \(cover) })", false),
            ("GET to an action with the same query, method restored", "method=post action=/session", "f.addEventListener('submit', e => { e.preventDefault(); f.action = '/session?email=' + i.value; f.method = 'get'; f.submit(); f.method = 'post' })", false),
        ]
        for (index, one) in cases.enumerated() {
            let name = "public-case-\(index)"
            func sent() -> Int { browser.log.count { $0.request.action == "remember-username" && $0.request.username == name } }
            try await visit(tab, Self.site + "/login-\(index)", "<!doctype html><title>login</title><form \(one.attributes)>\(Self.user)<button>Next</button></form><script>\(start)\(one.script)</script>")
            try await type(name, in: tab)
            if one.recorded { try await until(one.name) { sent() == 1 } }
            try await Task.sleep(for: .milliseconds(500))
            // The page goes away in the end, which must not decide anything either.
            try await visit(tab, Self.site + "/done-\(index)", "<!doctype html><title>done</title>")
            try await Task.sleep(for: .milliseconds(100))
            XCTAssertEqual(sent(), one.recorded ? 1 : 0, one.name)
        }
        // Step 2 lists the account of a form that a window handler made a POST.
        let name = "public2"
        try await visit(tab, Self.site + "/late", "<!doctype html><title>login</title><form action=/session>\(Self.user)<button>Next</button></form><script>addEventListener('submit', e => { e.target.method = 'post' })</script>")
        try await type(name, in: tab)
        try await until(name) { browser.log.contains { $0.request.username == name && $0.response.status == "remembered" } }
        let list = try await passwordList(browser, tab)
        XCTAssertEqual(list.narrowed, true); XCTAssertEqual(list.suggestions?.map(\.username), [name])
        // So does the page that a script opens. Its step 1 is known only as the old page goes away.
        let before = browser.log.count
        browser.next = password()
        try await visit(tab, Self.site + "/login-next", "<!doctype html><title>login</title><form action=/session>\(Self.user)<button>Next</button></form><script>document.querySelector('form').addEventListener('submit', e => { e.preventDefault(); location.href = '/next' })</script>")
        try await type("public3", in: tab)
        try await until("password list of the next page") { browser.log.dropFirst(before).contains { $0.request.action == "list" && $0.request.field == "password" } }
        let first = try XCTUnwrap(browser.log.dropFirst(before).first { $0.request.action == "list" && $0.request.field == "password" }?.response)
        XCTAssertEqual(first.narrowed, true); XCTAssertEqual(first.suggestions?.map(\.username), ["public3"])
    }

    /// Picks a row of the username picker. A press before the picker has settled is refused with
    /// two lines of text above the rows, so every other press goes to where a row is then.
    private func pickRow(_ browser: Browser, _ tab: Tab, after before: Int, delay: Int = 800) async throws {
        try await visit(tab, Self.site + "/login", login())
        tab.owner?.window.makeFirstResponder(tab.page)
        _ = try await tab.page.evaluateJavaScript("document.querySelector('[name=email]').focus(); 0")
        try await until("username list") { browser.log.dropFirst(before).contains { $0.request.action == "list" && $0.request.field == "username" } }
        func picked() -> Bool { browser.log.dropFirst(before).contains { $0.request.action == "commit" && $0.request.stage == "username" && $0.response.status == "committed" } }
        for attempt in 0..<8 where !picked() {
            try await Task.sleep(for: .milliseconds(attempt == 0 ? delay : 800))
            try press(NSPoint(x: 120, y: attempt.isMultiple(of: 2) ? 95 : 150), in: tab)
            try await Task.sleep(for: .milliseconds(300))
        }
        try await until("pick", picked)
    }

    /// The first password list of step 2 knows the account, wherever the page shows its password.
    func testTheFirstListOfStep2KnowsTheSubmittedAccount() async throws {
        let vault = isolatedVaultSession(); defer { vault.lock() }
        let browser = try await browser(vault); defer { browser.close() }
        let tab = browser.open(), secret = "<input type=password autocomplete=current-password style=width:200px;height:30px>"
        let start = "const f = document.querySelector('form'), i = f.elements.email, other = document.querySelector('[name=other]');"
        let cover = "i.style.display = 'none'; i.insertAdjacentHTML('afterend', '\(secret)'); i.nextElementSibling.focus();"
        let beyond = "i.remove(); other.contentDocument.body.innerHTML = '\(secret)'; other.contentDocument.querySelector('input').focus();"
        let cases: [(name: String, attributes: String, script: String, recorded: Bool)] = [
            ("POST into a blank frame, password at once", "method=post action=/session target=sink", "f.addEventListener('submit', e => { e.preventDefault(); f.submit(); \(cover) })", true),
            ("the same without a method", "action=/session target=sink", "f.addEventListener('submit', e => { e.preventDefault(); f.submit(); \(cover) })", false),
            ("without a method, a POST only after it was sent", "action=/session target=sink", "f.addEventListener('submit', e => { e.preventDefault(); f.submit(); setTimeout(() => { f.method = 'post'; \(cover) }, 200) })", false),
            ("the same by GET, method restored", "method=post action=/session target=sink", "f.addEventListener('submit', e => { e.preventDefault(); f.method = 'get'; f.submit(); f.method = 'post'; \(cover) })", false),
            ("password in another frame", "method=post action=/session", "f.addEventListener('submit', e => { e.preventDefault(); \(beyond) })", true),
            ("password in another frame, later", "action=/session", "f.addEventListener('submit', e => { e.preventDefault(); setTimeout(() => { \(beyond) }, 200) })", true),
        ]
        for (index, one) in cases.enumerated() { for earlier in [false, true] {
            // Leaving the site ends the case before. Then without and with an earlier account of
            // this site, which must not be used in place of the submitted one.
            try await visit(tab, "https://b.example/between", "<!doctype html><title>between</title>")
            if earlier {
                try await visit(tab, Self.site + "/earlier-\(index)", login("document.querySelector('form').addEventListener('submit', e => e.preventDefault() || setTimeout(() => { e.target.innerHTML = '<input type=password>' }, 100))"))
                let count = browser.log.count
                try await type("public3", in: tab)
                try await until("earlier name") { browser.log.dropFirst(count).contains { $0.request.username == "public3" && $0.response.status == "remembered" } }
            }
            let before = browser.log.count
            try await visit(tab, Self.site + "/case-\(index)-\(earlier)", "<!doctype html><title>login</title><iframe name=sink hidden></iframe><iframe name=other width=260 height=60></iframe><form \(one.attributes)>\(Self.user)<button>Next</button></form><script>\(start)\(one.script)</script>")
            try await type("public1", in: tab)
            func lists() -> [SafariFillResponse] { browser.log.dropFirst(before).filter { $0.request.action == "list" && $0.request.field == "password" && $0.request.url.contains("/case-") }.map(\.response) }
            try await until(one.name) { !lists().isEmpty }
            try await Task.sleep(for: .milliseconds(300))
            let names = browser.log.dropFirst(before).filter { $0.request.action == "remember-username" && $0.request.username != nil }
            XCTAssertEqual(names.map(\.request.username), one.recorded ? ["public1"] : [], one.name)
            if one.recorded {
                XCTAssertTrue(lists().allSatisfy { $0.narrowed == true && $0.suggestions?.map(\.username) == ["public1"] }, "\(one.name), \(earlier)")
                let remembered = try XCTUnwrap(browser.log.dropFirst(before).firstIndex { $0.request.username == "public1" })
                let asked = try XCTUnwrap(browser.log.dropFirst(before).firstIndex { ["continue", "list"].contains($0.request.action) && $0.request.field != "username" && $0.request.url.contains("/case-") })
                XCTAssertLessThan(remembered, asked, one.name)
            } else {
                // An earlier step 1 stays as it was, also when the user goes on and leaves the page.
                key("z", in: try XCTUnwrap(tab.owner?.window))
                let after = try await passwordList(browser, tab, path: "/after-\(index)-\(earlier)")
                for list in lists() + [after] {
                    XCTAssertEqual(list.narrowed, earlier, one.name); XCTAssertEqual(list.suggestions?.count, earlier ? 1 : 3, one.name)
                    if earlier { XCTAssertEqual(list.suggestions?.map(\.username), ["public3"], one.name) }
                }
                XCTAssertFalse(browser.log.dropFirst(before).contains { $0.request.username == "public1" }, one.name)
            }
        } }
    }

    /// A new login replaces the one before it, also when its name never reaches Vault.
    func testAFailedReplacementNeverLeavesTheEarlierAccount() async throws {
        let vault = isolatedVaultSession(); defer { vault.lock() }
        let browser = try await browser(vault); defer { browser.close() }
        let tab = browser.open(), moves = "document.querySelector('form').addEventListener('submit', e => e.preventDefault() || setTimeout(() => { e.target.innerHTML = '<input type=password>' }, 100))"
        for (index, failure) in [Browser.Failure.answer, .transport, nil].enumerated() { for picked in [false, true] {
            let start = browser.log.count, name = "\(String(describing: failure)), \(picked ? "picked" : "typed")"
            if picked { try await pickRow(browser, tab, after: start, delay: index == 0 ? 0 : 800) } else {
                try await visit(tab, Self.site + "/first", login(moves))
                try await type("public1", in: tab)
                try await until("first name") { browser.log.dropFirst(start).contains { $0.request.username == "public1" && $0.response.status == "remembered" } }
            }
            let replaced = browser.log.count
            browser.failNextName = failure
            try await visit(tab, Self.site + "/second", login(moves))
            try await type("public2", in: tab)
            try await until("second name") { browser.log.dropFirst(replaced).contains { $0.request.username == "public2" && $0.response.status == (failure == nil ? "remembered" : "error") } }
            let list = try await passwordList(browser, tab, path: "/then-\(index)-\(picked)")
            XCTAssertEqual(list.narrowed, failure == nil, name)
            XCTAssertEqual(Set(list.suggestions?.map(\.username) ?? []), failure == nil ? ["public2"] : ["public1", "public2", "public3"], name)
            let after = browser.log.dropFirst(replaced)
            XCTAssertFalse(after.contains { $0.request.action == "continue" && $0.response.status == "ok" }, name)
            if failure != nil {
                let forgot = try XCTUnwrap(after.firstIndex { $0.request.action == "remember-username" && $0.request.username == "" && $0.response.status == "forgotten" }, name)
                XCTAssertLessThan(forgot, try XCTUnwrap(after.firstIndex { ["continue", "list"].contains($0.request.action) && $0.request.url.contains("/then-") }), name)
            }
        } }
    }

    func testLeavingTheSiteEndsTypedAndPickedStep1InTheShippedExtension() async throws {
        let vault = isolatedVaultSession(); defer { vault.lock() }
        let browser = try await browser(vault); defer { browser.close() }
        func ends() -> Int { browser.log.count { $0.request.action == "remember-username" && $0.request.username == nil && $0.response.status == "forgotten" } }
        let other = browser.open()
        try await visit(other, Self.site + "/login", login("document.querySelector('form').addEventListener('submit', e => e.preventDefault() || setTimeout(() => { e.target.innerHTML = '<input type=password>' }, 100))"))
        try await type("public3", in: other)
        try await until("the other tab's step 1") { browser.log.contains { $0.request.username == "public3" && $0.response.status == "remembered" } }

        let tab = browser.open()
        for (index, away) in Self.away.enumerated() { for picked in [false, true] {
            let before = browser.log.count, ended = ends()
            if picked {
                try await pickRow(browser, tab, after: before)
            } else {
                try await visit(tab, Self.site + "/login", login("document.querySelector('form').addEventListener('submit', e => e.preventDefault() || setTimeout(() => { e.target.innerHTML = '<input type=password>' }, 100))"))
                try await type("public1", in: tab)
                try await until("typed step 1") { browser.log.dropFirst(before).contains { $0.request.username == "public1" && $0.response.status == "remembered" } }
            }
            // Other pages of the site keep it.
            try await visit(tab, Self.site + "/wait", "<!doctype html><title>wait</title>")
            if !picked { // A pick continues by itself instead of showing a list.
                let kept = try await passwordList(browser, tab)
                XCTAssertEqual(kept.narrowed, true); XCTAssertEqual(kept.suggestions?.map(\.username), ["public1"]); XCTAssertEqual(kept.totalCount, 3)
            }
            XCTAssertEqual(ends(), ended, "same origin")
            // Another site, without any Vault field, and back.
            try await visit(tab, away, "<!doctype html><title>help</title><p>Public help")
            if index == 0 { // The Back button first: the page before is still in memory.
                tab.page.goBack()
                try await until("Back") { tab.page.url?.host() == "a.example" && !tab.page.isLoading }
            }
            let back = try await passwordList(browser, tab, path: "/again-\(index)-\(picked)")
            XCTAssertEqual(ends(), ended + 1, "\(away), \(picked ? "picked" : "typed")")
            XCTAssertEqual(back.narrowed, false); XCTAssertEqual(back.suggestions?.count, 3)
            XCTAssertFalse(browser.log.dropFirst(before).contains { $0.request.action == "continue" && $0.response.status == "ok" }, "no password by itself")
        } }
        // The other tab was never touched.
        let untouched = try await passwordList(browser, other)
        XCTAssertEqual(untouched.narrowed, true); XCTAssertEqual(untouched.suggestions?.map(\.username), ["public3"])
    }
}
