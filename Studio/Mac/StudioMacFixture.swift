import SwiftUI
import AppKit
import WebKit
import DesignKit
import BitwardenSdk
import VaultCore

extension StudioFixture {
    func prepareMac() {
        if surface.id == "unlock", state == "password-typed", let approval = coordinator.desktopUnlock.approval {
            // Public text in the field shows the lock screen's submit arrow. Enter it after the
            // field takes focus, as typing would, so the text is not shown selected.
            Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(300))
                approval.password = "public-fixture"
            }
        }
        if ["ssh-approval", "browser-unlock"].contains(surface.id) {
            let browser = surface.id == "browser-unlock"
            var requester = browser ? AccessRequester.chrome : MacDemo.terminal
            requester.destination = "github.com"
            // Public fixture identity: a verified client gets the 1 minute note.
            if !browser { requester.signer = .init(teamID: "PUBLIC", signingIdentifier: "com.apple.Terminal") }
            if state == "conn" { requester = .conn }
            if state == "long-request" { requester.name = "A long application name for reviewing panel layout" }
            let password = state.hasPrefix("password")
            let approval = SSHApproval(biometric: !password, authorize: { [weak self] password, _ in
                guard password == "studio", let self else { return false }
                vault.isUnlocked = true; finish("Approved demo request"); closed = true; return true
            }, revoke: { _ in })
            let panel = AccessRequestPanel()
            panel.prepareStudio(.init(requester: requester,
                title: browser ? ChromeFillController.unlockTitle(requester) : MacSSHAgent.title(requester: requester, key: state == "unlock" ? nil : "Development key"),
                showsGraceNote: !browser && state != "unlock"),
                approval: approval, browser: browser, fallback: { [weak self] in self?.finish("Selected another demo provider"); self?.closed = true })
            if state == "password-error" { approval.password = "public-fixture"; approval.submitPassword() }
            access = panel
        }
        if surface.id.hasPrefix("chrome-") { prepareChrome() }
    }

    private func prepareChrome() {
        let pipe = Pipe()
        chromePipe = pipe
        let controller = ChromeFillController(connection: .init(verifiedIdentity: .bundledChromeHelper), input: pipe.fileHandleForReading, output: pipe.fileHandleForWriting, vault: vault) {}
        controller.studioAction = { [weak self] message in self?.finish(message); self?.closed = true }
        let assertion = #"{"publicKey":{"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","rpId":"github.com"}}"#
        let registration = #"{"publicKey":{"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","rp":{"id":"github.com","name":"GitHub"},"user":{"id":"AQID","name":"demo@example.com"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}"#
        var mode = "fill-login"
        var options: String?
        var save: ChromePasswordSave?
        var url = "https://github.com/login"
        if surface.id == "chrome-passkey" {
            // github.com has one identity; linear.app has three. All public layout data.
            let multiple = state.hasPrefix("multiple") || state == "error"
            let host = multiple ? "linear.app" : "github.com"
            url = "https://\(host)/login"
            mode = "passkey-get"
            options = #"{"publicKey":{"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","rpId":"\#(host)"}}"#
            if multiple {
                for (name, user) in [("alex@work", "alex@acme.example"), ("alex personal", "alex@personal.example"),
                                     ("Studio shared", "studio@acme.example")] {
                    vault.items.append(VaultItem(id: "login-Linear \(name)", name: name, username: user, password: nil, notes: nil,
                        uris: [LoginUriView(uri: "https://linear.app/login", match: .host, uriChecksum: nil)],
                        requiresMasterPassword: false, isLogin: true))
                }
            }
            let ids = multiple ? ["login-Linear alex@work", "login-Linear alex personal", "login-Linear Studio shared"] : ["login-GitHub"]
            let keys = ids.compactMap { id in vault.items.first { $0.id == id }.map { VaultDemo.passkey($0, rpID: host) } }
            // An unlocked Vault signs with no prompt: only a locked panel asks, once, to unlock.
            vault.isUnlocked = !(state.hasSuffix("locked") || state.hasPrefix("password") || state == "cancelled")
            if vault.isUnlocked { controller.completePasskeyLookup(state == "none" ? [] : keys, in: vault, revision: vault.accessRevision) }
            controller.passkeyPanel.demoFingerprint = true
            switch state {
            case "single-locked", "multiple-locked": controller.showPasskeyDemoApproval()
            case "password": controller.passkeyPassword()
            case "password-error":
                controller.passkeyPassword()
                if let approval = controller.activeApproval { approval.password = "public-fixture"; approval.submitPassword() }
            case "signing", "multiple-signing": controller.selectedPasskey = keys[min(1, keys.count - 1)]; controller.usingPasskey = true
            case "cancelled": controller.passkeyCancelled = true
            case "error":
                controller.selectedPasskey = keys[0]
                controller.message = "Vault could not sign in with this passkey."
            default: break
            }
        } else if surface.id == "chrome-save" {
            mode = "save-password"
            save = ChromePasswordSave(username: "alex-morgan", password: "public-new-password")
            if state == "new" { url = "https://example.invalid/login" }
        } else if surface.id == "chrome-create" { mode = "passkey-create"; options = registration }
        else if state == "none" { vault.items = [] }
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: url, mode: mode,
            recentItemID: nil, choose: true, passkeyOptions: options, save: save)
        if let options { controller.browserRequest = try? BrowserPasskeyRequest(url: url, json: options, creating: mode == "passkey-create") }
        if state == "error", surface.id != "chrome-passkey" {
            controller.message = "Vault could not complete this request. Choose an identity or use another provider."
        }
        chrome = controller
    }

    @ViewBuilder var macView: some View {
        switch surface.id {
        case "signin", "unlock", "library", "detail", "settings", "health", "trash":
            if vault.isUnlocked {
                VaultWindow(vault: vault, nav: nav, lock: { self.coordinator.lock() }) { MacSettingsPage(vault: vault, coordinator: coordinator) }
            } else { MacLockScreen(vault: vault, coordinator: coordinator) }
        case "tableplus": TablePlusImportView(vault: vault)
        case "ssh-approval", "browser-unlock": if let access { AccessRequestView(panel: access) }
        case "chrome-passkey": if let chrome { ChromePasskeyView(controller: chrome, panel: chrome.passkeyPanel, fixtureFingerprint: true) }
        case "chrome-fill", "chrome-save", "chrome-create": if let chrome { ChromeFillView(controller: chrome) }
        case "native-provider": providerView
        default: sharedView
        }
    }

    private var providerView: some View {
        let asserting = state == "passkeys"
        let creating = state == "create"
        let registration = VaultDemo.passkeyRequest
        let ceremony = NativePasskeyCeremony(creating: creating, rpID: "github.com", clientDataHash: Data(repeating: 7, count: 32),
            userHandle: Data([1, 2, 3]), userName: "demo@example.com", algorithms: [-7])
        let fixture = NativePasskeyProviderResponse(id: "public-studio", status: "ready",
            destinations: creating ? PasskeyDestination.list(vault: vault, request: registration) : [],
            candidates: [.init(id: "public-credential", title: "GitHub", username: "demo@example.com", revision: .now)])
        let proxy = asserting || creating ? NativePasskeyProxy(ceremony: ceremony, fixture: fixture) : nil
        return MacProviderView(vault: vault, services: ["https://github.com"], assertion: asserting ? ceremony.assertion : nil,
            registration: creating ? registration : nil, code: state == "codes", configuring: state == "configuring",
            requestedID: nil, proxy: proxy, done: { self.closed = true }, fill: { _ in self.finish("Filled demo credential"); self.closed = true },
            usePasskey: { _ in self.finish("Used demo passkey"); self.closed = true },
            create: { _ in self.finish("Created demo passkey"); self.closed = true }, cancel: { self.closed = true })
    }
}

/// State lives outside SwiftUI body evaluation so updates do not recreate controllers.
struct StudioMacPreview: View {
    let fixture: StudioFixture
    var body: some View {
        Group {
            if fixture.surface.platforms.contains("Extension") {
                StudioWebPreview(surface: fixture.surface, state: fixture.state)
            } else {
                fixture.macView
            }
        }
        .overlay(alignment: .topLeading) {
            if fixture.surface.id == "unlock" {
                HStack(spacing: 8) {
                    ForEach([Color(red: 1, green: 0.37, blue: 0.34),
                             Color(red: 1, green: 0.74, blue: 0.18),
                             Color(red: 0.16, green: 0.79, blue: 0.25)], id: \.self) { color in
                        Circle().fill(color).frame(width: 12, height: 12)
                    }
                }
                .padding(.leading, Kit.trafficLights.x)
                .padding(.top, Kit.trafficLights.y - 6)
                .allowsHitTesting(false).accessibilityHidden(true)
            }
        }
        .onChange(of: fixture.access?.request == nil) { old, closed in
            if !old && closed { fixture.closed = true }
        }
        .modifier(StudioInteraction(fixture: fixture))
        .kitAppearance()
        .environment(\.scenePhase, .active)
        .accessibilityElement(children: .contain)
    }
}

