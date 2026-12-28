#if DEBUG
import VaultCore
import SwiftUI
import AppKit
import ScreenCaptureKit
import BitwardenSdk
import DesignKit
import Security

/// Debug builds only. `VAULT_UI_DEMO=1` opens the window on made-up entries instead of the real vault,
/// and skips the keychain, the browser bridges and the SSH agent. `VAULT_UI_SNAPSHOTS=<directory>` also
/// walks the screens in dark and light mode, saves a PNG of each window, and quits. Nothing here
/// reads or writes vault data. Launch with `--args -ApplePersistenceIgnoreState YES` so a window
/// left closed by an earlier run does not stay closed.
@MainActor
enum MacDemo {
    static var enabled: Bool { VaultDemo.enabled }

    private static var snapshotDirectory: URL? {
        guard let path = ProcessInfo.processInfo.environment["VAULT_UI_SNAPSHOTS"], !path.isEmpty else { return nil }
        return URL(fileURLWithPath: path, isDirectory: true)
    }

    private static var attached = false

    static func session() -> VaultSession { VaultDemo.session() }

    /// Real authenticated Chrome transport with public fixtures, no Keychain/cache/SDK.
    /// VM harness controls fixture lock state with SIGUSR1 / SIGUSR2.
    static func runBridgeIfRequested() -> Bool {
        guard enabled, ProcessInfo.processInfo.environment["VAULT_BRIDGE_DEMO"] == "1" else { return false }
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        let vault = VaultDemo.session(unlocked: true)
        // Browser selection validates server-style UUIDs; display fixtures use names.
        vault.items = [VaultItem(id: "00000000-0000-0000-0000-000000000103", name: "GitHub",
            username: "demo@example.com", password: "public-fixture-password", notes: nil,
            uris: [LoginUriView(uri: "https://github.com", match: .domain, uriChecksum: nil)],
            requiresMasterPassword: false, isLogin: true)]
        // Public test card (Visa test number) for the real-Chrome card picker checks.
        var card = VaultItem(id: "00000000-0000-0000-0000-000000000106", name: "Public test card", username: nil, password: nil,
                             notes: nil, uris: [], requiresMasterPassword: false)
        card.type = .card
        card.card = CardView(cardholderName: "Public Fixture", expMonth: "09", expYear: "2028", code: "123", brand: "Visa",
                             number: "4111111111111111")
        vault.items.append(card)
        let nav = VaultNavigation()
        let sensor = DemoSensor.waiting
        // With the simulated sensor the window is the production MacContentView with
        // desktop activation on, so the lock screen activates as it does in a normal session.
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false,
                                              desktopActivationEnabled: sensor ? true : nil)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
                              styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        if sensor {
            // As the production Window scene: hidden title bar, Kit size.
            window.styleMask.insert([.fullSizeContentView, .miniaturizable, .resizable])
            window.titlebarAppearsTransparent = true; window.titleVisibility = .hidden
            window.setContentSize(Kit.windowSize)
        }
        // A plain hosting view has no scene. The production Window scene reports
        // .active while its window is open, also when another app is in front.
        window.contentView = sensor ? NSHostingView(rootView: MacContentView(coordinator: coordinator)
                .environment(\.scenePhase, .active)
                .frame(minWidth: Kit.windowMinSize.width, minHeight: Kit.windowMinSize.height))
            : NSHostingView(rootView: CaptureRoot(vault: vault, nav: nav, coordinator: coordinator).kitAppearance())
        window.title = "Vault · Public bridge fixtures"
        var sensorState: SensorBridgeState?
        if sensor {
            let state = SensorBridgeState(vault: vault, coordinator: coordinator, window: window)
            sensorState = state
            app.delegate = state
            DebugAuthLog.note("demo sensor waiting: canAuthenticate=true, Touch ID never succeeds")
        }
        window.center(); window.makeKeyAndOrderFront(nil); app.activate(ignoringOtherApps: true)
        signal(SIGUSR1, SIG_IGN); signal(SIGUSR2, SIG_IGN)
        let lock = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: .main)
        let unlock = DispatchSource.makeSignalSource(signal: SIGUSR2, queue: .main)
        lock.setEventHandler {
            if let sensorState { sensorState.lock(); return }
            vault.isUnlocked = false; NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        }
        unlock.setEventHandler { vault.isUnlocked = true }
        lock.resume(); unlock.resume()
        // Public passkey fixture for a real-Chrome panel check: one made-up identity
        // for the requesting site. The ceremony and its prompts are the production
        // ones; the fixture password is "public-fixture" and nothing is ever signed.
        // A locked request unlocks through the production panel and its one prompt.
        MacSessionBridge.demoConfigure = { controller in
            controller.unlockVault = nil
            controller.authenticateRequest = { session, password, request in
                // Simulated sensor: Touch ID runs the production unlock, which waits.
                if sensor, password == nil {
                    return await session.unlock(password: nil, reason: "unlock Vault for Google Chrome", request: request)
                }
                guard password == "public-fixture", request.isValid else { return false }
                session.isUnlocked = true; return true
            }
            if sensor {
                controller.canAuthenticate = DemoSensor.canAuthenticate
                controller.desktopUnlock = coordinator.desktopUnlock
            }
            controller.loadPasskeys = { request in
                let item = VaultItem(id: "00000000-0000-0000-0000-000000000104", name: "Demo identity",
                    username: "demo@example.com", password: nil, notes: nil,
                    uris: [LoginUriView(uri: "https://\(request.rpID)", match: .domain, uriChecksum: nil)],
                    requiresMasterPassword: false, isLogin: true)
                if !vault.items.contains(where: { $0.id == item.id }) { vault.items.append(item) }
                return [VaultDemo.passkey(item, rpID: request.rpID)]
            }
            controller.assertPasskey = { _, _, verified in
                // Evidence for the live check: the sign step was reached, with or without a prompt.
                ChromeNativeHost.note("demo-assert verified=\(await verified())")
                throw VaultError.message("Public fixture: this demo never signs.")
            }
        }
        MacSessionBridge.shared.start(vault: vault, unlock: { fixture, _ in fixture.isUnlocked = true },
                                     activity: {})
        // Real SSH approval check with a generated public test key, never a real one:
        // the fixture lists it and the production agent and panel handle requests.
        var sshAgent: MacSSHAgent?
        if let encoded = ProcessInfo.processInfo.environment["VAULT_SSH_DEMO_KEY_BASE64"],
           let data = Data(base64Encoded: encoded), let pem = String(data: data, encoding: .utf8) {
            let id = "00000000-0000-0000-0000-000000000105"
            var item = VaultItem(id: id, name: "Public test key", username: nil, password: nil, notes: nil, uris: [],
                                 requiresMasterPassword: false)
            item.type = .sshKey
            vault.items.append(item)
            vault.prepareDemoSSHKeys([VaultSSHKey(id: id, name: item.name)])
            let agent = MacSSHAgent()
            agent.session = vault
            agent.desktopUnlock = sensor ? coordinator.desktopUnlock : nil
            agent.history = AccessHistory(defaults: nil)
            // The VM has no Touch ID sensor: the fixture approves each prompt it shows
            // after two seconds. Which requests prompt is still the production rule.
            agent.canAuthenticate = { _ in true }
            agent.confirm = { _, _ in try? await Task.sleep(for: .seconds(2)); return true }
            agent.startDemo()
            vault.sshKeysLoaded?([VaultSSHKeyMaterial(id: id, name: item.name, privateKey: pem)])
            sshAgent = agent
        }
        withExtendedLifetime((lock, unlock, window, sshAgent, sensorState)) { app.run() }
        return true
    }

    static func attach(window: NSWindow, vault: VaultSession, nav: VaultNavigation) {
        guard enabled, !attached, let directory = snapshotDirectory else { return }
        attached = true
        Task { await runSnapshots(window: window, vault: vault, nav: nav, directory: directory) }
    }

    /// A separate public-fixture window makes capture independent of saved scene state.
    /// PNGs go through stdout to the runner, so the sandbox needs no filesystem exception.
    static func runCaptureIfRequested() -> Bool {
        guard enabled, ProcessInfo.processInfo.environment["VAULT_UI_SNAPSHOTS"] == "-" else { return false }
        let vault = session()
        let nav = VaultNavigation()
        let manualLock = ProcessInfo.processInfo.environment["VAULT_UI_MANUAL_LOCK"] == "1"
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false,
            desktopActivationEnabled: manualLock ? true : nil)
        let host = NSHostingView(rootView: CaptureRoot(vault: vault, nav: nav, coordinator: coordinator).kitAppearance()
            .environment(\.scenePhase, .active))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
                              styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.contentView = host
        window.setContentSize(NSSize(width: 900, height: 600))
        Task {
            if manualLock {
                await captureManualLock(window: window, coordinator: coordinator)
            } else if VaultDemo.screen == "unlock" {
                await captureUnlock(window: window, coordinator: coordinator)
            } else if ProcessInfo.processInfo.environment["VAULT_UI_MENUBAR_SNAPSHOTS"] == "1" {
                await captureMenuBar(coordinator: coordinator)
            } else if ProcessInfo.processInfo.environment["VAULT_UI_SSH_GRACE_SNAPSHOTS"] == "1" {
                await captureSSHGrace(vault: vault)
            } else if ProcessInfo.processInfo.environment["VAULT_UI_SSH_SNAPSHOTS"] == "1" {
                await captureSSH(window: window, vault: vault, nav: nav)
            } else if ProcessInfo.processInfo.environment["VAULT_UI_SEARCH_SNAPSHOTS"] == "1" {
                await captureSearch(window: window, vault: vault, nav: nav)
            } else if ProcessInfo.processInfo.environment["VAULT_UI_HEADER_SNAPSHOTS"] == "1" {
                await captureHeaders(window: window, vault: vault, nav: nav)
            } else if ProcessInfo.processInfo.environment["VAULT_UI_NATIVE_TOGGLE_SNAPSHOTS"] == "1" {
                await captureNativeSettings(window: window, vault: vault, nav: nav)
            } else {
                await runSnapshots(window: window, vault: vault, nav: nav, directory: URL(fileURLWithPath: "/unused"))
            }
        }
        NSApplication.shared.run()
        return true
    }

    /// Native manual-lock lifecycle on public state; no sensor/Keychain evaluation.
    private static func captureManualLock(window: NSWindow, coordinator: MacVaultCoordinator) async {
        let owner = coordinator.desktopUnlock
        owner.demoFingerprint = true; owner.record = { _ in }; owner.canAuthenticate = { _ in true }
        owner.authorize = { _, _, _ in false }
        coordinator.vault.biometricEnabled = true
        NSApp.setActivationPolicy(.regular)
        window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance); window.appearance = NSApp.appearance
            owner.cancel(); coordinator.vault.isUnlocked = true
            coordinator.activate(); await pause(0.4)
            coordinator.lock(); await pause(0.5)
            guard owner.approval?.mode == .biometric, !coordinator.vault.isUnlocked else { exit(1) }
            print("VAULT_MANUAL_LOCK|automatic|fingerprint-fixture|\(tag)")
            await captureNative(window, "manual-lock-automatic-fingerprint-\(tag)")
            coordinator.showPassword = true; await pause(0.4)
            await captureNative(window, "manual-lock-password-empty-\(tag)")
            owner.approval?.password = "public-fixture-password"; await pause(0.2)
            await captureNative(window, "manual-lock-password-filled-\(tag)")
            owner.approval?.submitPassword(); await pause(0.4)
            await captureNative(window, "manual-lock-password-error-\(tag)")
        }
        NSApp.terminate(nil)
    }

    private static func captureUnlock(window: NSWindow, coordinator: MacVaultCoordinator) async {
        NSApp.setActivationPolicy(.regular)
        let owner = coordinator.desktopUnlock
        owner.demoFingerprint = true
        owner.canAuthenticate = { _ in true }
        owner.record = { _ in }
        owner.authorize = { _, _, _ in false }
        coordinator.vault.biometricEnabled = true
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        if ProcessInfo.processInfo.environment["VAULT_UI_WATERMARK_COVERAGE"] == "1" {
            owner.activate(automatically: true)
            await captureWatermarkCoverage(window: window, desktop: true)
            NSApp.terminate(nil); return
        }
        if ProcessInfo.processInfo.environment["VAULT_UI_WATERMARK_PROOF"] == "1" {
            owner.activate(automatically: true)
            await pause(0.5)
            guard let approval = owner.approval else { print("Missing public lock fixture"); exit(1) }
            await captureWatermarkProof(window: window, approval: approval, visible: { owner.visible && owner.active })
            NSApp.terminate(nil); return
        }
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            window.appearance = NSApp.appearance
            coordinator.cancelChangingAccount()
            coordinator.showPassword = false
            owner.activate(automatically: true)
            await pause(1)
            await captureNative(window, "unlock-pending-\(tag)")
            coordinator.showPassword = true
            await pause(1)
            await captureNative(window, "unlock-password-\(tag)")
            owner.approval?.password = "public-fixture-password"
            await pause(0.4)
            await captureNative(window, "unlock-password-filled-\(tag)")
            owner.approval?.submitPassword()
            await pause(0.4)
            await captureNative(window, "unlock-password-error-\(tag)")
            coordinator.startChangingAccount()
            await pause(1)
            await captureNative(window, "unlock-account-\(tag)")
            // A first launch has no saved vault: only the sign-in form, without Cancel.
            let account = coordinator.vault.cache
            coordinator.changingAccount = false
            coordinator.vault.cache = nil
            await pause(1)
            await captureNative(window, "unlock-first-\(tag)")
            coordinator.vault.cache = account
        }
        NSApp.terminate(nil)
    }

    /// Exercise the real search shortcut and Escape in a public-fixture window.
    private static func captureSearch(window: NSWindow, vault: VaultSession, nav: VaultNavigation) async {
        NSApp.setActivationPolicy(.regular)
        vault.isUnlocked = true
        nav.show(.all)
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            window.appearance = NSApp.appearance
            await pause(1)
            await captureNative(window, "search-before-\(tag)")
            // Start from a clicked row, not the initial window responder.
            for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                let click = NSEvent.mouseEvent(with: type, location: NSPoint(x: 320, y: 510),
                    modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                    windowNumber: window.windowNumber, context: nil, eventNumber: 1,
                    clickCount: 1, pressure: type == .leftMouseDown ? 1 : 0)!
                NSApp.sendEvent(click)
            }
            await pause(0.3)
            let find = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                timestamp: 0, windowNumber: window.windowNumber, context: nil,
                characters: "/", charactersIgnoringModifiers: "/", isARepeat: false, keyCode: 44)!
            NSApp.sendEvent(find)
            await pause(0.5)
            guard let field = window.firstResponder as? NSTextView else { print("Search did not focus"); exit(1) }
            await captureNative(window, "search-focused-\(tag)")
            for character in "GitHub" {
                let key = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                    context: nil, characters: String(character), charactersIgnoringModifiers: String(character),
                    isARepeat: false, keyCode: 0)!
                NSApp.sendEvent(key)
            }
            await pause(0.5)
            guard nav.search == "GitHub" else { print("Search input failed"); exit(1) }
            await captureNative(window, "search-typed-\(tag)")
            NSApp.sendEvent(find)
            await pause(0.2)
            guard nav.search == "GitHub/", window.firstResponder === field else {
                print("Slash intercepted text entry"); exit(1)
            }
            let escape = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                timestamp: 0, windowNumber: window.windowNumber, context: nil,
                characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: false, keyCode: 53)!
            NSApp.sendEvent(escape)
            await pause(0.5)
            guard nav.search.isEmpty, !(window.firstResponder is NSTextView) else { print("Escape did not close search"); exit(1) }
            await captureNative(window, "search-dismissed-\(tag)")
            NSApp.sendEvent(find)
            await pause(0.3)
            guard window.firstResponder is NSTextView, nav.search.isEmpty else {
                print("Slash did not reopen empty search"); exit(1)
            }
            window.makeFirstResponder(nil)
            NSApp.sendEvent(escape)
            await pause(0.3)
            guard !(window.firstResponder is NSTextView), nav.search.isEmpty else {
                print("Escape did not cancel unfocused search"); exit(1)
            }
            nav.tags = VaultTagFilter(selected: ["orbit"], match: .any)
            await pause(0.3)
            await captureNative(window, "search-tags-\(tag)")
            nav.tags = VaultTagFilter()


            // Fixed Trash search keeps the page header present and does not focus on entry.
            nav.open(.trash)
            await pause(0.5)
            guard !(window.firstResponder is NSTextView) else { print("Trash stole focus"); exit(1) }
            let commandFind = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: .command,
                timestamp: 0, windowNumber: window.windowNumber, context: nil,
                characters: "f", charactersIgnoringModifiers: "f", isARepeat: false, keyCode: 3)!
            guard window.performKeyEquivalent(with: commandFind) else { print("Trash shortcut failed"); exit(1) }
            await pause(0.5)
            guard let trashField = window.firstResponder as? NSTextView else { print("Trash did not focus"); exit(1) }
            trashField.insertText("GitHub", replacementRange: NSRange(location: NSNotFound, length: 0))
            await pause(0.5)
            guard nav.search == "GitHub" else { print("Trash search input failed"); exit(1) }
            await captureNative(window, "trash-search-typed-\(tag)")
            NSApp.sendEvent(escape)
            await pause(0.5)
            guard nav.search.isEmpty, nav.page == .trash, !(window.firstResponder is NSTextView) else {
                print("Trash Escape did not clear and unfocus"); exit(1)
            }
            await captureNative(window, "trash-search-cleared-\(tag)")
            nav.show(.all)
        }
        NSApp.terminate(nil)
    }

    /// Native compositor captures: public fixtures, no account access or browser services.
    private static func captureHeaders(window: NSWindow, vault: VaultSession, nav: VaultNavigation) async {
        NSApp.setActivationPolicy(.regular)
        vault.isUnlocked = true
        nav.show(.all)
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            window.appearance = NSApp.appearance
            await pause(1)
            scrollForHeader(window.contentView)
            await pause(1)
            await captureNative(window, "vault-list-\(tag)")
            for (page, name) in [(VaultNavigation.Page.health, "health"), (.trash, "trash"), (.settings, "settings")] {
                nav.open(page)
                await pause(1)
                await captureNative(window, "vault-\(name)-\(tag)")
            }
            nav.show(.all)
            nav.selectedID = "login-GitHub"
            await pause(0.5)
            await captureNative(window, "vault-detail-\(tag)")
            func item(_ id: String) -> VaultItem { vault.items.first { $0.id == id }! }
            let editors: [(String, AnyView)] = [
                ("vault-editor", AnyView(LoginEditor(vault: vault, item: item("login-GitHub")))),
                ("vault-editor-database", AnyView(DatabaseEditor(vault: vault, item: item("db-Production")))),
                ("vault-editor-card", AnyView(RecordEditor(vault: vault, kind: .card, item: item("card-Amex Business")))),
                ("vault-editor-ssh", AnyView(SSHKeyEditor(vault: vault, item: item("ssh-Deploy key"))))
            ]
            for (name, view) in editors {
                let host = NSHostingView(rootView: view.environment(\.scenePhase, .active).kitAppearance())
                let editor = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 640),
                                      styleMask: [.borderless], backing: .buffered, defer: false)
                editor.isReleasedWhenClosed = false
                editor.appearance = NSApp.appearance
                editor.contentView = host
                editor.center()
                editor.makeKeyAndOrderFront(nil)
                await pause(1)
                editor.makeFirstResponder(nil)
                if name == "vault-editor" {
                    await captureNative(editor, "vault-editor-rest-\(tag)")
                }
                scrollForHeader(editor.contentView)
                await pause(1)
                await captureNative(editor, "\(name)-\(tag)")
                if name == "vault-editor" || name == "vault-editor-ssh" {
                    scrollToBottom(editor.contentView)
                    await pause(1)
                    await captureNative(editor, "\(name)-bottom-\(tag)")
                }
                editor.close()
            }
            window.makeKeyAndOrderFront(nil)
        }
        NSApp.terminate(nil)
    }

    private static func scrollForHeader(_ view: NSView?) {
        guard let view else { return }
        if let scroll = view as? NSScrollView, let document = scroll.documentView {
            let maximum = max(0, document.bounds.height - scroll.contentView.bounds.height)
            scroll.contentView.scroll(to: NSPoint(x: 0, y: min(180, maximum)))
            scroll.reflectScrolledClipView(scroll.contentView)
        }
        view.subviews.forEach { scrollForHeader($0) }
    }

    /// Public fixtures only. Capture this process's active window so native switch tint is visible.
    private static func captureNativeSettings(window: NSWindow, vault: VaultSession, nav: VaultNavigation) async {
        NSApp.setActivationPolicy(.regular)
        vault.isUnlocked = true
        nav.open(.settings)
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            window.appearance = NSApp.appearance
            for on in [true, false] {
                vault.biometricEnabled = on
                await pause(1.2)
                await captureNative(window, "\(tag)-settings-\(on ? "on" : "off")")
            }
            scroll(window.contentView, to: 200)
            await pause(0.5)
            await captureNative(window, "\(tag)-settings-access")
            scrollToBottom(window.contentView)
            await pause(0.5)
            await captureNative(window, "\(tag)-settings-bottom")
            // Recreate the Settings page at its initial scroll position for the next appearance.
            nav.open(.health)
            await pause(0.2)
            nav.open(.settings)
        }
        NSApp.terminate(nil)
    }

    static func captureNative(_ window: NSWindow, _ name: String) async {
        do {
            let image = try await windowImage(window)
            guard let data = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else { exit(1) }
            try emitSnapshot(data, name)
        } catch { print("Native capture failed: \(error)"); exit(1) }
    }

    /// One of this process's own windows at 2x, with no shadow. Needs no screen-recording permission.
    private static func windowImage(_ window: NSWindow) async throws -> CGImage {
        let content = try await SCShareableContent.currentProcess
        guard let ownWindow = content.windows.first(where: { $0.windowID == CGWindowID(window.windowNumber) }) else {
            print("Native demo window is missing"); exit(1)
        }
        let config = SCStreamConfiguration()
        config.width = Int(window.frame.width * 2)
        config.height = Int(window.frame.height * 2)
        config.showsCursor = false
        config.ignoreShadowsSingleWindow = true
        return try await SCScreenshotManager.captureImage(
            contentFilter: SCContentFilter(desktopIndependentWindow: ownWindow), configuration: config)
    }

    private static func emitSnapshot(_ data: Data, _ name: String) throws {
        if let directory = snapshotDirectory, ProcessInfo.processInfo.environment["VAULT_UI_SNAPSHOTS"] != "-" {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let file = directory.appendingPathComponent(name + ".png")
            try data.write(to: file)
            print("VAULT_SNAPSHOT_PATH|\(file.path)")
        } else {
            print("VAULT_SNAPSHOT|\(name)|\(data.base64EncodedString())")
        }
    }

    /// The panel over a stand-in browser window, laid out at their real relative positions.
    /// It proves the placement, which a capture of the panel alone cannot.
    static func captureComposite(base: NSWindow, over panel: NSWindow, _ name: String) async {
        do {
            let below = try await windowImage(base), above = try await windowImage(panel)
            let scale = 2.0, frame = base.frame
            guard let context = CGContext(data: nil, width: below.width, height: below.height, bitsPerComponent: 8, bytesPerRow: 0,
                space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { exit(1) }
            context.draw(below, in: CGRect(x: 0, y: 0, width: below.width, height: below.height))
            // CGContext's origin is bottom-left, like AppKit's screen space.
            context.draw(above, in: CGRect(x: (panel.frame.minX - frame.minX) * scale, y: (panel.frame.minY - frame.minY) * scale,
                                           width: Double(above.width), height: Double(above.height)))
            guard let image = context.makeImage(),
                  let data = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else { exit(1) }
            try emitSnapshot(data, name)
        } catch { print("Composite capture failed: \(error)"); exit(1) }
    }

    /// The production flyout panel on made-up requests, below a stand-in for the icon: the demo adds
    /// nothing to the menu bar. Then the icon itself at each fill, at 1x and enlarged.
    private static func captureMenuBar(coordinator: MacVaultCoordinator) async {
        NSApp.setActivationPolicy(.regular)
        guard let screen = NSScreen.main?.visibleFrame else { print("Missing screen"); exit(1) }
        let button = NSRect(x: screen.midX, y: screen.maxY, width: VaultMenuBarController.itemWidth, height: 24)
        let agent = MacSSHAgent()
        agent.session = coordinator.vault
        let coordinator = MacVaultCoordinator(vault: coordinator.vault, defaults: nil, browserLaunch: false, sshAgent: agent)
        let controller = VaultMenuBarController(coordinator: coordinator, openDesktop: {})
        let xcode = AccessRequester(name: "com.apple.dt.Xcode", bundleIdentifier: "com.apple.dt.Xcode",
                                    signer: .init(teamID: "PUBLIC", signingIdentifier: "com.apple.dt.Xcode"))
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            for state in ["recent", "empty", "locked"] {
                agent.prepareDemoRecent(state == "empty" ? [] : [
                    SSHRecentRequest(date: .now.addingTimeInterval(-120), requester: sshTerminal("github.com"), keyName: "Deploy key", outcome: .allowed),
                    SSHRecentRequest(date: .now.addingTimeInterval(-2_700), requester: xcode, keyName: "Deploy key", outcome: .denied),
                    SSHRecentRequest(date: .now.addingTimeInterval(-3_600), requester: sshTerminal(nil), keyName: nil, outcome: .allowed),
                ])
                coordinator.vault.isUnlocked = state != "locked"
                controller.showFlyout(below: button, visibleFrame: screen)
                await pause(0.8)
                guard let panel = controller.panel else { print("Missing flyout"); exit(1) }
                print("VAULT_MENUBAR|\(state)-\(tag)|\(panel.frame.size)|app-active=\(NSApp.isActive)")
                await captureNative(panel, "menubar-\(state)-\(tag)")
                controller.closeFlyout(.toggle)
            }
            let host = NSHostingView(rootView: MenuBarIconSheet())
            let sheet = NSWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.borderless],
                                 backing: .buffered, defer: false)
            sheet.isReleasedWhenClosed = false; sheet.contentView = host
            sheet.center(); sheet.orderFrontRegardless()
            await pause(0.5)
            await captureNative(sheet, "menubar-icons-\(tag)")
            sheet.close()
        }
        NSApp.terminate(nil)
    }

    /// Apple's ssh, started from Terminal. The sandbox often hides the host, which is then nil.
    private static func sshTerminal(_ destination: String?, forwarding: Bool = false) -> AccessRequester {
        var requester = terminal
        requester.signer = .init(teamID: "", signingIdentifier: "com.apple.ssh")
        requester.chain = ["ssh"]; requester.destination = destination; requester.forwarding = forwarding
        return requester
    }

    /// The SSH grace flow through the production agent, panel, popover and flyout, on a made-up key.
    /// The clock stands still between steps, so every countdown is the same in each run.
    private static func captureSSHGrace(vault: VaultSession) async {
        NSApp.setActivationPolicy(.regular)
        guard let screen = NSScreen.main?.visibleFrame else { print("Missing screen"); exit(1) }
        let button = NSRect(x: screen.midX, y: screen.maxY, width: VaultMenuBarController.itemWidth, height: 24)
        let key = "ssh-Deploy key"
        vault.isUnlocked = true
        vault.biometricEnabled = true
        vault.prepareDemoSSHKeys([VaultSSHKey(id: key, name: "Deploy key")])
        let agent = MacSSHAgent(), panel = AccessRequestPanel()
        // The saved SSH switch is the user's. Neither agent of this process may have it.
        guard !agent.enabled, !MacSSHAgent.shared.enabled else { print("The demo read a saved setting"); exit(1) }
        agent.session = vault
        agent.history = AccessHistory(defaults: nil)
        agent.panel = panel
        agent.canAuthenticate = { _ in true }
        // The fixture answers the panel itself. Nothing evaluates Touch ID or signs.
        agent.confirm = { _, _ in true }
        panel.startsAuthentication = false
        panel.demoFingerprint = true
        var window: NSWindow?
        panel.present = { window = $0; MacPopupWindow.present($0) }
        var clock = ContinuousClock.now
        agent.now = { clock }
        var requester = sshTerminal(nil)
        agent.requester = { _ in requester }
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, sshAgent: agent)
        let menuBar = VaultMenuBarController(coordinator: coordinator, openDesktop: {})
        let surface = SSHGraceSurface(agent: agent, menuBar: menuBar)
        surface.place = { (button, screen) }
        surface.toastLifetime = .seconds(600); surface.noticeLifetime = .seconds(600)

        var id: UInt64 = 0
        func ask(_ from: AccessRequester) async {
            id += 1
            let request = NativeSSHAgent.Request(id: id, kind: "sign", cipher_id: key, process: "ssh", forwarding: from.forwarding)
            requester = from
            Task { _ = await agent.handle(request) }
            await pause(0.1)
        }
        func pass(_ seconds: Double) { clock += .seconds(seconds); agent.tick() }
        /// A new minute of grace with nothing on screen, through the Touch ID panel.
        func approve(_ from: AccessRequester, capture: String? = nil) async {
            agent.endGrace(); surface.receive(.locked)
            await ask(from)
            if let capture {
                await pause(0.8)
                guard let window else { print("Missing SSH panel"); exit(1) }
                await captureNative(window, capture)
            }
            panel.approval?.attached()
            await pause(0.3)
            guard agent.grace != nil, panel.request == nil else { print("Missing grace"); exit(1) }
            pass(18)
        }
        func capturePopover(_ name: String) async {
            await pause(0.6)
            guard let panel = surface.panel else { print("Missing popover: \(name)"); exit(1) }
            print("VAULT_SSH_GRACE|\(name)|\(panel.frame.size)|key=\(panel.isKeyWindow)|app-active=\(NSApp.isActive)")
            await captureNative(panel, name)
        }
        let hop = sshTerminal("jump.example", forwarding: true)
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            await approve(sshTerminal("github.com"), capture: "grace-touch-id-\(tag)")
            await ask(sshTerminal("github.com"))
            await capturePopover("grace-signed-\(tag)")
            agent.endGrace()
            await capturePopover("grace-ended-\(tag)")
            await approve(hop, capture: "grace-touch-id-forwarded-\(tag)")
            // Layout only: a local follow-up signs at once and never waits.
            var local = SSHFollowUp(request: .init(id: 0, kind: "sign", cipher_id: key, process: "ssh", forwarding: false),
                                    requester: sshTerminal("github.com"), keyName: "Deploy key", state: .waiting)
            local.veto = .init(signsAt: clock + .seconds(3), duration: SSHGrace.veto)
            surface.receive(.waiting(local))
            await capturePopover("grace-waiting-local-\(tag)")
            surface.receive(.locked)
            await ask(hop); pass(2)
            await capturePopover("grace-waiting-forwarded-\(tag)")
            await ask(sshTerminal(nil, forwarding: true)); await ask(hop); await ask(sshTerminal(nil))
            await capturePopover("grace-burst-\(tag)")
            menuBar.showFlyout(below: button, visibleFrame: screen)
            await pause(0.8)
            guard let flyout = menuBar.panel, surface.panel == nil else { print("Missing flyout"); exit(1) }
            await captureNative(flyout, "grace-flyout-\(tag)")
            menuBar.closeFlyout(.toggle)
            agent.endGrace()
            await capturePopover("grace-cancelled-\(tag)")
            await approve(hop)
            await ask(hop); pass(5)
            await capturePopover("grace-signed-after-wait-\(tag)")
        }
        NSApp.terminate(nil)
    }

    private static func captureSSH(window: NSWindow, vault: VaultSession, nav: VaultNavigation) async {
        vault.isUnlocked = true
        NSApp.setActivationPolicy(.regular)
        window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance); window.appearance = NSApp.appearance
            for revealed in [false, true] {
                VaultDemo.revealSSHKeys = revealed
                nav.selectedID = nil; await pause(0.2)
                nav.selectedID = "ssh-Deploy key"; await pause(0.8)
                await captureNative(window, "ssh-saved-\(revealed ? "shown" : "hidden")-\(tag)")
                let host = NSHostingView(rootView: SSHKeyEditor(vault: vault)
                    .environment(\.scenePhase, .active).kitAppearance())
                let editor = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 660),
                                      styleMask: [.borderless], backing: .buffered, defer: false)
                editor.isReleasedWhenClosed = false; editor.appearance = NSApp.appearance
                editor.contentView = host; editor.setContentSize(NSSize(width: 560, height: 660))
                editor.center(); editor.makeKeyAndOrderFront(nil); await pause(0.8)
                await captureNative(editor, "ssh-new-\(revealed ? "shown" : "hidden")-\(tag)")
                if revealed {
                    scroll(host, to: 240); await pause(0.3)
                    await captureNative(editor, "ssh-new-shown-scrolled-\(tag)")
                }
                editor.close(); window.makeKeyAndOrderFront(nil)
            }
        }
        NSApp.terminate(nil)
    }

    /// `VAULT_DEMO_SENSOR=waiting` bridge fixture: the app delegate's reopen and
    /// activation hooks as in `VaultMacDelegate`, the simulated sensor on every
    /// Touch ID path, and one log line whenever the lock state changes.
    @MainActor final class SensorBridgeState: NSObject, NSApplicationDelegate {
        let vault: VaultSession, coordinator: MacVaultCoordinator, window: NSWindow
        private let fixtureItems: [VaultItem], fixtureKeys: [VaultSSHKey]
        private var ticker: Timer?, last = ""

        init(vault: VaultSession, coordinator: MacVaultCoordinator, window: NSWindow) {
            self.vault = vault; self.coordinator = coordinator; self.window = window
            fixtureItems = vault.items; fixtureKeys = vault.sshKeys
            super.init()
            vault.readUnlockKey = DemoSensor.readUnlockKey
            let desktop = coordinator.desktopUnlock
            desktop.canAuthenticate = DemoSensor.canAuthenticate
            desktop.authorize = { [weak self] vault, password, request in
                guard let password else { return await vault.unlock(password: nil, request: request) }
                guard password == "public-fixture", request.isValid else { return false }
                self?.restoreFixtures()
                vault.isUnlocked = true; return true
            }
            coordinator.start()
            ticker = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
                MainActor.assumeIsolated { self?.report() }
            }
        }

        /// The coordinator's real lock; the fixture entries stay for the next unlock.
        func lock() {
            coordinator.lock()
            restoreFixtures()
        }

        private func restoreFixtures() {
            if vault.items.isEmpty { vault.items = fixtureItems }
            if vault.sshKeys.isEmpty, !fixtureKeys.isEmpty { vault.prepareDemoSSHKeys(fixtureKeys) }
        }

        private func report() {
            let desktop = coordinator.desktopUnlock
            let approval = desktop.approval.map { $0.mode == .biometric ? "touch-id" : "password" } ?? (desktop.waitingForTouchID ? "waiting" : "none")
            let line = "state appActive=\(NSApp.isActive) window=\(window.isVisible ? "open" : "closed") unlocked=\(vault.isUnlocked) isUnlocking=\(vault.isUnlocking) busy=\(vault.busy) lockScreen=\(approval) lockActive=\(desktop.active)"
            guard line != last else { return }
            last = line
            DebugAuthLog.note(line)
        }

        func applicationDidBecomeActive(_ notification: Notification) {
            guard !NSApp.isHidden else { return }
            coordinator.desktopActivated()
        }
        func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
        func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
            coordinator.reopen()
            window.makeKeyAndOrderFront(nil)
            return false
        }
    }

    private struct CaptureRoot: View {
        let vault: VaultSession
        let nav: VaultNavigation
        let coordinator: MacVaultCoordinator
        var body: some View {
            Group {
                if vault.isUnlocked {
                    VaultWindow(vault: vault, nav: nav, lock: {}) {
                        MacSettingsPage(vault: vault, coordinator: coordinator)
                    }
                } else {
                    MacLockScreen(vault: vault, coordinator: coordinator)
                }
            }
            .ignoresSafeArea()
            .background(DesktopUnlockSurface(visibility: coordinator.desktopUnlock.visibilityChanged,
                escape: coordinator.desktopUnlock.handleEscape,
                acceptsEscape: { !vault.isUnlocked && !coordinator.changingAccount }))
        }
    }

    // MARK: Snapshots

    private static func scroll(_ view: NSView?, to y: CGFloat) {
        guard let view else { return }
        if let scroll = view as? NSScrollView {
            scroll.contentView.scroll(to: NSPoint(x: 0, y: y))
            scroll.reflectScrolledClipView(scroll.contentView)
        }
        view.subviews.forEach { self.scroll($0, to: y) }
    }

    private static func scrollToBottom(_ view: NSView?) {
        guard let view else { return }
        if let scroll = view as? NSScrollView, let document = scroll.documentView {
            // Include the fixed footer's safe-area inset when reaching the last form row.
            let bottom = document.bounds.height - scroll.contentView.bounds.height + scroll.contentInsets.bottom
            scroll.contentView.scroll(to: NSPoint(x: 0, y: max(0, bottom)))
            scroll.reflectScrolledClipView(scroll.contentView)
        }
        view.subviews.forEach { scrollToBottom($0) }
    }

    private static func runSnapshots(window: NSWindow, vault: VaultSession, nav: VaultNavigation, directory: URL) async {
        if ProcessInfo.processInfo.environment["VAULT_UI_SNAPSHOTS"] != "-" {
            do { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }
            catch { print("Capture directory is not writable: \(error.localizedDescription)"); exit(1) }
        }
        let selections = [("login", "login-GitHub"), ("ssh", "ssh-Deploy key"), ("database", "db-Production"),
                          ("card", "card-Amex Business"), ("note", "note-Domain renewals")]
        for (tag, appearance) in [("dark", NSAppearance.Name.darkAqua), ("light", .aqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            vault.isUnlocked = false
            await pause(1.2)
            capture(window, directory, "\(tag)-1-locked")

            vault.isUnlocked = true
            await pause(1.2)
            nav.show(.all)
            await pause(0.5)
            capture(window, directory, "\(tag)-2-all-items")
            for (name, id) in selections {
                nav.selectedID = id
                await pause(0.5)
                capture(window, directory, "\(tag)-3-\(name)")
            }
            nav.show(.all)
            nav.tags = VaultTagFilter(selected: ["orbit", "design"], match: .any)
            await pause(0.5)
            capture(window, directory, "\(tag)-3-tags-any")
            nav.tags = VaultTagFilter(selected: ["orbit", "laravel cloud"], match: .all)
            await pause(0.5)
            capture(window, directory, "\(tag)-3-tags-all")
            nav.tags = VaultTagFilter(selected: ["design", "production"], match: .all)
            await pause(0.5)
            capture(window, directory, "\(tag)-3-tags-none")
            nav.tags = VaultTagFilter()
            // The vault filter lives in the "All items" context menu; the header names it.
            nav.scope = .folder("folder-work")
            nav.show(.all)
            await pause(0.5)
            capture(window, directory, "\(tag)-3-scope-folder")
            nav.show(.identities)
            await pause(0.5)
            capture(window, directory, "\(tag)-3-scope-empty")
            nav.open(.health)
            await pause(1.0)
            capture(window, directory, "\(tag)-3-scope-health")
            nav.open(.trash)
            await pause(0.5)
            capture(window, directory, "\(tag)-3-scope-trash")
            nav.scope = .all
            nav.open(.settings)
            await pause(0.6)
            capture(window, directory, "\(tag)-4-settings")
            scrollToBottom(window.contentView)
            await pause(0.3)
            capture(window, directory, "\(tag)-4-settings-bottom")
            nav.open(.health)
            await pause(1.0)
            capture(window, directory, "\(tag)-5-health")
            nav.open(.trash)
            await pause(0.5)
            capture(window, directory, "\(tag)-6-trash")
            await captureSheets(vault: vault, directory: directory, tag: tag)
        }
        NSApp.terminate(nil)
    }

    /// Each sheet, drawn on its own at the size it takes as a sheet.
    private static func captureSheets(vault: VaultSession, directory: URL, tag: String) async {
        func item(_ id: String) -> VaultItem { vault.items.first { $0.id == id }! }
        let sheets: [(String, AnyView)] = [
            ("login", AnyView(LoginEditor(vault: vault, item: item("login-GitHub")))),
            // New entries are built by +'s own sheet builder, so a wrapper there shows here.
            ("login-new", AnyView(NewItemButton.editor(.login, vault: vault))),
            ("database", AnyView(DatabaseEditor(vault: vault, item: item("db-Production")))),
            ("database-new", AnyView(NewItemButton.editor(.database, vault: vault))),
            ("card", AnyView(RecordEditor(vault: vault, kind: .card, item: item("card-Amex Business")))),
            ("note", AnyView(RecordEditor(vault: vault, kind: .secureNote, item: item("note-Domain renewals")))),
            ("ssh", AnyView(SSHKeyEditor(vault: vault, item: item("ssh-Deploy key")))),
            ("ssh-import", AnyView(SSHKeyEditor(vault: vault, mode: .importKey))),
            ("properties", AnyView(EntryPropertiesEditor(vault: vault, item: item("login-GitHub")))),
            ("duplicate", AnyView(DuplicateEntryEditor(vault: vault, item: item("note-Domain renewals")) { _ in })),
            ("tags", AnyView(TagFilterView(vault: vault, filter: .constant(VaultTagFilter(selected: ["orbit", "laravel cloud"], match: .all))))),
            ("folders", AnyView(FoldersView(vault: vault))),
            ("tableplus", AnyView(TablePlusImportView(vault: vault))),
            ("pending", AnyView(PendingChangesView(vault: vault))),
            ("licenses", AnyView(OpenSourceLicenses()))
        ]
        for (index, (name, view)) in sheets.enumerated() {
            // Outside a scene the phase is not active, and the editors cover themselves.
            let host = NSHostingView(rootView: view.environment(\.scenePhase, .active))
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.borderless],
                                  backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = host
            window.setContentSize(host.fittingSize)
            await pause(0.6)
            capture(window, directory, "\(tag)-7-\(String(format: "%02d", index + 1))-\(name)")
            window.close()
        }
    }

    // MARK: Access requests

    static let terminal = AccessRequester(name: "Terminal", bundleIdentifier: "com.apple.Terminal",
                                          path: "/System/Applications/Utilities/Terminal.app")

    /// Recent access on made-up requests, newest first.
    static var accessHistory: [AccessEntry] {
        let now = Date.now
        func entry(_ client: AccessClient, _ operation: AccessOperation, _ outcome: AccessOutcome, _ minutes: Double) -> AccessEntry {
            AccessEntry(date: now.addingTimeInterval(-minutes * 60), client: client, operation: operation, outcome: outcome)
        }
        return [
            entry(.ssh(.init(teamID: "PUBLIC", signingIdentifier: "com.apple.Terminal")), .sshSign, .allowed, 2),
            entry(.chrome, .login, .allowed, 5),
            entry(.connectedApp(id: ConnectedApp.conn.id, signer: nil), .database, .allowed, 64),
            entry(.vault, .unlock, .allowed, 190),
            entry(.ssh(nil), .sshUnlock, .cancelled, 1500),
            entry(.safari, .otp, .allowed, 2900),
            entry(.autofill, .passkeySignIn, .allowed, 3100),
        ]
    }

    private static var accessPanel: AccessRequestPanel?
    private(set) static var accessIconFixture: NSImage?

    /// `VAULT_UI_SCREEN=access-<state>` opens the access request window:
    /// ssh-unlock, ssh-sign, ssh-sign-password, ssh-password-filled, no-app, guessed.
    private static func showAccessFixture(_ state: String) {
        accessIconFixture = nil
        var requester = terminal
        requester.chain = ["git", "ssh"]
        requester.destination = "github.com"
        var key: String?
        switch state {
        case "browser-unlock", "browser-password", "browser-password-filled", "browser-password-error":
            requester = .chrome; requester.destination = "github.com"
            if let icon = ProcessInfo.processInfo.environment["VAULT_UI_BROWSER_PUBLIC_ICON"] {
                accessIconFixture = NSImage(contentsOfFile: icon)
            }
        case "ssh-t3":
            // Public fixture only: the VM has no installed T3 desktop bundle.
            // Point at a fixture app containing public T3 artwork, never a vault.
            requester = AccessRequester(name: "t3", chain: ["node", "codex", "ssh"], destination: "vm")
            if let fixture = ProcessInfo.processInfo.environment["VAULT_UI_T3_ICON_BUNDLE"] {
                let home = URL(fileURLWithPath: "/Users/public-fixture")
                requester = AccessRequester.resolve([
                    .init(pid: 4, name: "ssh", arguments: ["ssh", "vm"]),
                    .init(pid: 3, name: "codex"), .init(pid: 2, name: "node"),
                    .init(pid: 50, name: "t3", path: home.appendingPathComponent(
                        ".t3/headless/runtime/versions/t3-0.1.5-custom.20261030.8-darwin-arm64/t3").path)
                ], iconHome: home, iconApplication: { _ in URL(fileURLWithPath: fixture) }) ?? requester
            }
            if let icon = ProcessInfo.processInfo.environment["VAULT_UI_T3_PUBLIC_ICON"] {
                accessIconFixture = NSImage(contentsOfFile: icon)
            }
            diagnosePublicCodePath()
        case "ssh-sign", "ssh-sign-password", "ssh-password-filled", "ssh-password-error":
            requester = sshTerminal("github.com"); requester.chain = ["git", "ssh"]
            key = "Development key"
        case "no-app": requester = AccessRequester(name: "backup-agent", path: "/usr/local/bin/backup-agent", chain: ["ssh"])
        case "guessed": requester.guessed = true
        case "long": requester.name = "A very long application name for a public layout fixture"; key = "A long development key name"
        default: break
        }
        let panel = AccessRequestPanel()
        accessPanel = panel
        let password = ["ssh-forwarded-password", "ssh-sign-password", "ssh-password-filled", "ssh-password-error", "guessed", "browser-password", "browser-password-filled", "browser-password-error"].contains(state)
        let approval = SSHApproval(biometric: !password, authorize: { _, _ in false }, revoke: { _ in })
        // Demo uses a static system glyph for layout only. It never evaluates
        // authentication, reads Keychain, or claims a successful fingerprint.
        panel.startsAuthentication = false
        if state.hasPrefix("ssh-forwarded") {
            requester = sshTerminal("first-hop.example", forwarding: true)
            if state == "ssh-forwarded-unknown" {
                requester = AccessRequester(name: "An unknown process", guessed: true, forwarding: true)
            }
            key = state == "ssh-forwarded-unlock" ? nil : "Development key"
        }
        panel.demoFingerprint = state != "ssh-native-control"
        panel.show(.init(requester: requester, title: state.hasPrefix("browser-") ? ChromeFillController.unlockTitle(requester) : MacSSHAgent.title(requester: requester, key: key),
                         showsGraceNote: key != nil && requester.signer != nil),
                   approval: approval, useAnotherProvider: state.hasPrefix("browser-") ? {} : nil)
        if ["ssh-password-filled", "browser-password-filled"].contains(state) { approval.password = "public-fixture-password" }
        if ["ssh-password-error", "browser-password-error"].contains(state) {
            approval.password = "public-fixture-wrong-password"
            approval.submitPassword()
        }
        captureDemoWindow()
    }

    /// Bounded, opt-in public-fixture diagnostic for an unrelated VM process.
    /// Never prints paths, code hashes, signing dictionaries, or account data.
    private static func diagnosePublicCodePath() {
        let environment = ProcessInfo.processInfo.environment
        guard let number = environment["VAULT_UI_CODE_PATH_FIXTURE_PID"], let pid = Int32(number), pid > 1,
              let expected = environment["VAULT_UI_CODE_PATH_FIXTURE_EXPECTED"],
              URL(fileURLWithPath: expected).lastPathComponent == "vault-code-path-public-fixture" else { return }
        let direct = ProcessTable.executablePath(pid)
        var code: SecCode?
        var staticCode: SecStaticCode?
        var information: CFDictionary?
        let guest = SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code)
        let copied = code.map { SecCodeCopyStaticCode($0, [], &staticCode) }
        let info = staticCode.map { SecCodeCopySigningInformation($0, [], &information) }
        let resolved = ((information as? [String: Any])?[kSecCodeInfoMainExecutable as String] as? URL)?.path
        func match(_ path: String?) -> String { path == nil ? "unavailable" : path == expected ? "match" : "different" }
        print("VAULT_CODE_PATH_FIXTURE|proc=\(match(direct))|public-code=\(match(resolved))|guest=\(guest)|static=\(copied.map(String.init) ?? "none")|info=\(info.map(String.init) ?? "none")")
    }

    /// With `VAULT_PASSKEY_SNAPSHOTS=1`, prints light and dark captures of the key window, then quits.
    private static func captureDemoWindow() {
        guard ProcessInfo.processInfo.environment["VAULT_PASSKEY_SNAPSHOTS"] == "1" else { return }
        Task {
            await pause(1)
            guard let window = NSApp.keyWindow else { print("Missing demo request window"); exit(1) }
            if ProcessInfo.processInfo.environment["VAULT_UI_WATERMARK_COVERAGE"] == "1" {
                await captureWatermarkCoverage(window: window, desktop: false)
                NSApp.terminate(nil); return
            }
            if ProcessInfo.processInfo.environment["VAULT_UI_WATERMARK_PROOF"] == "1", let panel = accessPanel {
                await captureWatermarkProof(window: window, approval: panel.approval!, visible: { panel.visible })
                NSApp.terminate(nil); return
            }
            for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance); window.appearance = NSApp.appearance
                await pause(1)
                await captureNative(window, "passkey-destination-\(tag)")
            }
            NSApp.terminate(nil)
        }
    }

    /// Actual native windows at two sizes and phases, never authentication.
    private static func captureWatermarkCoverage(window: NSWindow, desktop: Bool) async {
        let sizes = desktop ? [CGSize(width: 900, height: 600), CGSize(width: 1200, height: 760)] : [window.frame.size]
        for (index, size) in sizes.enumerated() {
            if desktop { window.setContentSize(size); window.center() }
            for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance); window.appearance = NSApp.appearance
                await pause(0.5)
                let name = desktop ? "desktop-\(index)" : "popup-\(VaultDemo.screen ?? "access")"
                let onscreen = window.screen?.visibleFrame.contains(window.frame) == true
                print("VAULT_COVERAGE|\(name)|\(window.frame.width)x\(window.frame.height)|\(tag)|fully-onscreen=\(onscreen)")
                await captureNative(window, "\(name)-\(tag)-0")
                await pause(0.6)
                await captureNative(window, "\(name)-\(tag)-1")
            }
        }
    }

    /// Public renderer proof only. This changes no production authentication flow.
    private static func captureWatermarkProof(window: NSWindow, approval: SSHApproval, visible: () -> Bool) async {
        let dark = ProcessInfo.processInfo.environment["VAULT_UI_MOTION_DARK"] == "1"
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        NSApp.appearance = window.appearance
        await pause(0.5)
        guard visible() else { print("Watermark proof window not visible"); exit(1) }
        let reduced = ProcessInfo.processInfo.environment["VAULT_UI_REDUCE_MOTION"] == "1"
        let tag = reduced ? "reduced" : "normal"
        print("VAULT_WATERMARK|visible=\(visible())|fixture-reduce=\(reduced)|system-reduce=\(NSWorkspace.shared.accessibilityDisplayShouldReduceMotion)")
        await captureNative(window, "watermark-\(tag)-0")
        await pause(0.6)
        await captureNative(window, "watermark-\(tag)-1")
        guard !reduced else { return }
        // Pending-evaluation fixture: motion must remain at the same slow speed.
        approval.request.setEvaluating(true)
        await pause(0.2)
        await captureNative(window, "watermark-evaluating-0")
        await pause(0.6)
        await captureNative(window, "watermark-evaluating-1")
        approval.request.setEvaluating(false)
        await pause(0.2)
        await captureNative(window, "watermark-finished-0")
        await pause(0.6)
        await captureNative(window, "watermark-finished-1")
        window.orderOut(nil)
        await pause(0.3)
        print("VAULT_WATERMARK|native-visible=\(window.isVisible)|occluded=\(!window.occlusionState.contains(.visible))")
        guard !visible() else { print("Hidden watermark remained visible"); exit(1) }
        print("VAULT_WATERMARK|visible=false|hidden-native-view-cache")
        captureHiddenWatermark(window, "watermark-hidden-0")
        await pause(0.6)
        captureHiddenWatermark(window, "watermark-hidden-1")
    }

    private static func captureHiddenWatermark(_ window: NSWindow, _ name: String) {
        guard let view = window.contentView, let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { exit(1) }
        view.cacheDisplay(in: view.bounds, to: rep)
        guard let data = rep.representation(using: .png, properties: [:]) else { exit(1) }
        print("VAULT_SNAPSHOT|\(name)|\(data.base64EncodedString())")
    }

    // MARK: Browser request window

    private static var chromeFill: ChromeFillController?

    /// `VAULT_UI_SCREEN=chrome-<state>` opens the browser-request window on made-up data:
    /// passkey, passkey-rp, passkey-none, create, save, update, list, unlock.
    static func showChromeFillIfRequested() {
        if enabled, let screen = VaultDemo.screen, screen.hasPrefix("provider-") {
            showProviderFixture(String(screen.dropFirst(9))); return
        }
        if enabled, let screen = VaultDemo.screen, screen.hasPrefix("access-") {
            showAccessFixture(String(screen.dropFirst(7))); return
        }
        if enabled, let screen = VaultDemo.screen, screen.hasPrefix("chrome-panel-") {
            showNativePasskeyFixture(String(screen.dropFirst(13))); return
        }
        if enabled, let screen = VaultDemo.screen, screen.hasPrefix("conn-passkey-") {
            showConnPasskeyFixture(String(screen.dropFirst(13))); return
        }
        guard enabled, let screen = VaultDemo.screen, screen.hasPrefix("chrome-") else { return }
        let state = String(screen.dropFirst(7))
        if let icon = ProcessInfo.processInfo.environment["VAULT_UI_BROWSER_PUBLIC_ICON"] {
            accessIconFixture = NSImage(contentsOfFile: icon)
        }
        if let appearance = ProcessInfo.processInfo.environment["VAULT_UI_APPEARANCE"] {
            NSApp.appearance = NSAppearance(named: appearance == "light" ? .aqua : .darkAqua)
        }
        let vault = VaultDemo.session(unlocked: !["unlock", "unlock-error", "database-unlock-error", "passkey-unlock"].contains(state))
        let pipe = Pipe()
        let controller = ChromeFillController(connection: state == "database-unlock-error" ? .demoApp : .init(verifiedIdentity: .bundledChromeHelper), input: pipe.fileHandleForReading, output: pipe.fileHandleForWriting, vault: vault) {}
        let site = state == "passkey-rp" ? "app.github.com" : "github.com"
        let challenge = BrowserPasskeyRequest.encode(Data(repeating: 7, count: 32))
        let getJSON = #"{"publicKey":{"challenge":"\#(challenge)","rpId":"github.com"}}"#
        let createJSON = #"{"publicKey":{"challenge":"\#(challenge)","rp":{"id":"github.com","name":"GitHub"},"user":{"id":"AQID","name":"demo-handle"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}"#
        switch state {
        case "passkey", "passkey-choice", "passkey-rp", "passkey-none", "passkey-transition", "passkey-using", "passkey-loading", "passkey-error", "passkey-unlock":
            controller.request = ChromeFillRequest(version: 1, id: "demo", url: "https://\(site)/login", mode: "passkey-get",
                                                   recentItemID: nil, choose: false, passkeyOptions: getJSON)
            controller.browserRequest = try? BrowserPasskeyRequest(url: "https://\(site)/login", json: getJSON, creating: false)
            if !["passkey-none", "passkey-transition"].contains(state) {
                controller.browserPasskeys = ["login-GitHub", "login-Figma"].prefix(state == "passkey-choice" ? 1 : 2).compactMap { id in
                    vault.items.first { $0.id == id }.map(demoPasskey)
                }
            }
            controller.usingPasskey = state == "passkey-using"
            if ["passkey-loading", "passkey-transition"].contains(state) { controller.passkeyLookup = .loading }
            else if vault.isUnlocked { controller.completePasskeyLookup(controller.browserPasskeys, in: vault, revision: vault.authorizationGeneration) }
            if state == "passkey-error" {
                controller.message = "Vault could not use this passkey. Choose an identity or use another provider."
            }
        case "create":
            controller.request = ChromeFillRequest(version: 1, id: "demo", url: "https://github.com/settings", mode: "passkey-create",
                                                   recentItemID: nil, choose: false, passkeyOptions: createJSON)
            controller.browserRequest = try? BrowserPasskeyRequest(url: "https://github.com/settings", json: createJSON, creating: true)
        case "save", "update":
            controller.request = ChromeFillRequest(version: 1, id: "demo", url: state == "save" ? "https://books.example.com/login" : "https://github.com/login",
                                                   mode: "save-password", recentItemID: nil, choose: false,
                                                   save: ChromePasswordSave(username: "alex-morgan", password: "new-Passw0rd!"))
        case "database-unlock-error":
            controller.databaseRequest = VaultDatabaseRequest(version: 1, id: UUID().uuidString, kind: "database", mode: "list-database", allowUnlock: true)
            vault.error = "Master password could not unlock this vault."
        case "unlock", "unlock-error":
            if state == "unlock-error" { vault.error = "Master password could not unlock this vault." }
            controller.request = ChromeFillRequest(version: 1, id: "demo", url: "https://github.com/login", mode: "fill-login",
                                                   recentItemID: nil, choose: true)
        default:
            controller.request = ChromeFillRequest(version: 1, id: "demo", url: "https://dash.cloudflare.com/login", mode: "fill-login",
                                                   recentItemID: "login-Cloudflare", choose: true)
        }
        chromeFill = controller
        controller.showWindow()
        if state == "passkey-transition" {
            Task { await pause(0.3); controller.completePasskeyLookup([], in: vault, revision: vault.authorizationGeneration) }
        }
        captureDemoWindow()
    }

    private static func showNativePasskeyFixture(_ state: String) {
        if let icon = ProcessInfo.processInfo.environment["VAULT_UI_BROWSER_PUBLIC_ICON"] {
            accessIconFixture = NSImage(contentsOfFile: icon)
        }
        let vault = VaultDemo.session(unlocked: state != "locked")
        let pipe = Pipe()
        let controller = ChromeFillController(connection: .init(verifiedIdentity: .bundledChromeHelper), input: pipe.fileHandleForReading, output: pipe.fileHandleForWriting, vault: vault) {}
        let json = #"{"publicKey":{"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","rpId":"github.com"}}"#
        var geometry = ChromePanelState(windowID: 1, tabID: 1, revision: 1,
            left: 80, top: 70, width: 1100, height: 800, contentInset: 88, visible: true)
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://github.com/login",
            mode: "passkey-get", recentItemID: nil, choose: true, allowUnlock: true, passkeyOptions: json, panel: geometry)
        controller.browserRequest = try? BrowserPasskeyRequest(url: "https://github.com/login", json: json, creating: false)
        controller.browserPasskeys = ["login-GitHub", "login-Figma"].compactMap { id in vault.items.first { $0.id == id }.map(demoPasskey) }
        if ["one", "verify", "verify-password"].contains(state) {
            controller.browserPasskeys = Array(controller.browserPasskeys.prefix(1))
            if state != "one" {
                controller.selectedPasskey = controller.browserPasskeys.first
                controller.usingPasskey = true
                controller.showPasskeyDemoApproval(biometric: state == "verify")
            }
        }
        if state == "loading" { controller.passkeyLookup = .loading }
        else if vault.isUnlocked {
            controller.completePasskeyLookup(controller.browserPasskeys, in: vault, revision: vault.authorizationGeneration)
        }
        if state == "error" { controller.message = "Vault could not use this passkey. Choose an identity or use another provider." }
        controller.passkeyPanel.browserIsFrontmost = { _ in true }
        controller.passkeyPanel.demoFingerprint = true
        if state == "locked" { controller.showPasskeyDemoApproval() }
        controller.passkeyPanel.update(geometry)
        chromeFill = controller
        controller.showWindow()
        Task {
            guard let window = controller.passkeyPanel.window else { return }
            for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance); window.appearance = NSApp.appearance
                geometry.revision += 1; controller.passkeyPanel.update(geometry)
                await pause(0.7)
                await captureNative(window, "chrome-panel-\(state)-\(tag)")
            }
            controller.finish()
            NSApp.terminate(nil)
        }
    }

    /// `VAULT_UI_SCREEN=conn-passkey-<state>` shows Conn's passkey panel or create window on made-up
    /// data, in light and dark, with `VAULT_PASSKEY_SNAPSHOTS=1 VAULT_UI_SNAPSHOTS=<dir>`. Sign-in states:
    /// choose, one, verify, verify-password, locked, none, error. Creation states: create, create-verify,
    /// create-verify-password. A locked create uses the shared unlock panel, which is not changed here.
    private static func showConnPasskeyFixture(_ state: String) {
        if let icon = ProcessInfo.processInfo.environment["VAULT_UI_BROWSER_PUBLIC_ICON"] {
            accessIconFixture = NSImage(contentsOfFile: icon)
        }
        let creating = state.hasPrefix("create")
        let vault = VaultDemo.session(unlocked: state != "locked")
        let pipe = Pipe()
        // `VAULT_PASSKEY_ANCHOR=1`: a stand-in for Conn's browser window carries the anchor, and the
        // capture shows the panel over it. Nothing here takes key focus.
        let anchored = ProcessInfo.processInfo.environment["VAULT_PASSKEY_ANCHOR"] == "1"
        var browser: NSWindow?
        var anchor: VaultPasskeyAnchor?
        if anchored, let screen = NSScreen.main?.visibleFrame {
            let size = NSSize(width: 1100, height: 720)
            let frame = NSRect(x: (screen.midX - size.width / 2).rounded(), y: (screen.midY - size.height / 2).rounded(),
                               width: size.width, height: size.height)
            let window = NSWindow(contentRect: frame, styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false; window.titlebarAppearsTransparent = true; window.titleVisibility = .hidden
            window.contentView = NSHostingView(rootView: ConnBrowserStandIn(host: creating ? "github.com/settings" : "github.com/login"))
            window.setFrame(frame, display: true)
            window.orderFrontRegardless()
            browser = window
            // The page area sits below the toolbar, like the CEF view below Conn's own.
            anchor = VaultPasskeyAnchor(x: frame.minX, y: frame.minY, width: frame.width,
                                        height: frame.height - ConnBrowserStandIn.toolbar)
        }
        let controller = ChromeFillController(connection: .demoApp, input: pipe.fileHandleForReading, output: pipe.fileHandleForWriting, vault: vault,
            presentWindow: { MacPopupWindow.present($0, takingKey: !anchored) }) {}
        if anchored { controller.passkeyPanel.present = { window, _ in MacPopupWindow.present(window, takingKey: false) } }
        let challenge = BrowserPasskeyRequest.encode(Data(repeating: 7, count: 32))
        let options = creating
            ? #"{"publicKey":{"challenge":"\#(challenge)","rp":{"id":"github.com","name":"GitHub"},"user":{"id":"AQID","name":"demo-handle"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}"#
            : #"{"publicKey":{"challenge":"\#(challenge)","rpId":"github.com"}}"#
        controller.demoConn(VaultPasskeyRequest(mode: creating ? "passkey-create" : "passkey-get",
            url: creating ? "https://github.com/settings/security" : "https://github.com/login", options: options,
            anchor: anchor))
        controller.passkeyPanel.demoFingerprint = true
        if !creating {
            let identities = ["login-GitHub", "login-Figma"].compactMap { id in vault.items.first { $0.id == id }.map(demoPasskey) }
            switch state {
            case "none": break
            case "one", "verify", "verify-password": controller.browserPasskeys = Array(identities.prefix(1))
            default: controller.browserPasskeys = identities
            }
            if vault.isUnlocked {
                controller.completePasskeyLookup(controller.browserPasskeys, in: vault, revision: vault.authorizationGeneration)
            }
        }
        switch state {
        case "verify", "verify-password":
            controller.selectedPasskey = controller.browserPasskeys.first
            controller.usingPasskey = true
            controller.showPasskeyDemoApproval(biometric: state == "verify")
        case "locked": controller.showPasskeyDemoApproval()
        case "create-verify", "create-verify-password":
            controller.usingPasskey = true
            controller.showPasskeyDemoApproval(biometric: state == "create-verify")
        case "error": controller.message = "Passkey operation did not finish. Try again, or cancel."
        default: break
        }
        if let appearance = ProcessInfo.processInfo.environment["VAULT_UI_APPEARANCE"] {
            NSApp.appearance = NSAppearance(named: appearance == "light" ? .aqua : .darkAqua)
        }
        chromeFill = controller
        controller.showWindow()
        guard ProcessInfo.processInfo.environment["VAULT_PASSKEY_SNAPSHOTS"] == "1" else { return }
        Task {
            await pause(1)
            // The create window is the controller's own, not the sign-in panel's. It floats above Conn.
            guard let window = controller.passkeyPanel.window ?? NSApp.keyWindow
                ?? NSApp.windows.first(where: { $0 !== browser && $0.isVisible && $0.level == .floating })
            else { print("Missing Conn passkey window"); exit(1) }
            for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance); window.appearance = NSApp.appearance
                browser?.appearance = NSApp.appearance
                await pause(0.8)
                if let browser {
                    await captureComposite(base: browser, over: window, "conn-passkey-anchored-\(state)-\(tag)")
                    print("PLACEMENT|browser=\(browser.frame)|anchor=\(String(describing: anchor?.rect))|panel=\(window.frame)")
                } else {
                    await captureNative(window, "conn-passkey-\(state)-\(tag)")
                }
            }
            controller.finish()
            browser?.orderOut(nil)
            NSApp.terminate(nil)
        }
    }

    private static func showProviderFixture(_ state: String) {
        let vault = VaultDemo.session(unlocked: ["create", "plumtree", "quillpad", "chooser", "many", "many-bottom",
            "long-error", "long-error-bottom"].contains(state))
        if state == "plumtree" {
            let id = "00000000-0000-0000-0000-000000000253"
            vault.items = [VaultItem(id: id, name: "Plumtree", username: "demo@example.com", password: nil, notes: nil,
                uris: [LoginUriView(uri: "https://account.plumtree.test/login", match: .host, uriChecksum: nil)],
                requiresMasterPassword: false, isLogin: true)]
            let account = vault.cache!
            vault.cache = EncryptedVault(version: account.version, server: account.server, email: account.email, kdf: account.kdf,
                encryptedKey: account.encryptedKey, encryptedPrivateKey: account.encryptedPrivateKey,
                sync: try! JSONSerialization.data(withJSONObject: ["ciphers": [["id": id, "name": "public-layout-only",
                    "key": "public-layout-only", "type": 1, "revisionDate": "2026-10-15T00:00:00Z", "login": ["fido2Credentials": []]]]]), syncedAt: .now)
        }
        if state == "busy" { vault.busy = true }
        if state.hasPrefix("long-error") {
            vault.error = String(repeating: "The public fixture could not complete this request. ", count: 45)
        }
        let quillpad = state == "quillpad" || state == "chooser"
        let request = PasskeyRegistrationRequest(rpID: quillpad ? "quillpad.example" : state == "plumtree" ? "plumtree.test" : "github.com",
            userName: quillpad ? "public.alex@example.com" : "demo-handle",
            userHandle: Data([1, 2, 3]), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])
        let showingPasskeys = state == "passkey" || state.hasPrefix("many")
        let ceremony = NativePasskeyCeremony(creating: !showingPasskeys, rpID: request.rpID,
            clientDataHash: request.clientDataHash, userHandle: request.userHandle, userName: request.userName, algorithms: [-7])
        var proxy: NativePasskeyProxy?
        if state == "opening" { proxy = NativePasskeyProxy(ceremony: ceremony) }
        if state == "create" || state == "plumtree" || state == "error" || showingPasskeys || quillpad {
            let destinations = quillpad ? [
                PasskeyDestination(id: "public-quillpad", name: "Quillpad", username: "public.alex@example.com",
                    revision: "2026-10-16T00:00:00Z", sessionGeneration: vault.sessionGeneration, hasPasskey: false, matchesWebsite: true,
                    preferred: true, unavailableReason: nil),
                PasskeyDestination(id: "public-older", name: "Quillpad older login", username: "public.alex@example.com",
                    revision: "2026-10-16T00:00:00Z", sessionGeneration: vault.sessionGeneration, hasPasskey: false, matchesWebsite: true,
                    preferred: false, unavailableReason: nil),
                PasskeyDestination(id: "public-attachment", name: "Quillpad with attachment", username: "public.alex@example.com",
                    revision: "2026-10-16T00:00:00Z", sessionGeneration: vault.sessionGeneration, hasPasskey: false, matchesWebsite: true,
                    preferred: false, unavailableReason: "This older login has data Vault cannot safely upgrade."),
                PasskeyDestination(id: "public-other", name: "Public unrelated login", username: "other@example.com",
                    revision: "2026-10-16T00:00:00Z", sessionGeneration: vault.sessionGeneration, hasPasskey: false, matchesWebsite: false,
                    preferred: false, unavailableReason: nil)
            ] : PasskeyDestination.list(vault: vault, request: request)
            let fixture = NativePasskeyProviderResponse(id: "public-fixture", status: state == "error" ? "error" : "ready",
                destinations: destinations,
                candidates: state.hasPrefix("many")
                    ? (0..<30).map { .init(id: "public-credential-\($0)", title: "Public account \($0)",
                        username: "demo-handle-\($0)", revision: .now) }
                    : [.init(id: "public-credential", title: "GitHub", username: "demo-handle", revision: .now)])
            proxy = NativePasskeyProxy(ceremony: ceremony, fixture: fixture)
        }
        let view = MacProviderView(vault: vault, services: ["https://" + request.rpID], assertion: showingPasskeys ? ceremony.assertion : nil,
            registration: showingPasskeys ? nil : request, code: false, configuring: false, requestedID: nil, proxy: proxy,
            done: {}, fill: { _ in }, usePasskey: { _ in }, create: { _ in }, cancel: {})
        // Exercise the same measured preferred-size reporting as the extension.
        let parent = ProviderFixtureContainer(content: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 100),
            styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentViewController = parent
        window.center(); window.makeKeyAndOrderFront(nil)
        Task {
            await pause(1)
            if state == "chooser" {
                NotificationCenter.default.post(name: Notification.Name("VaultDemoOpenPasskeyChooser"), object: nil)
                await pause(0.5)
            }
            for (tag, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance); window.appearance = NSApp.appearance
                await pause(0.5)
                if state.hasSuffix("-bottom") { await pause(0.5); scrollToBottom(window.contentView) }
                await pause(0.5); await captureNative(state == "chooser" ? window.attachedSheet ?? window : window,
                    "provider-\(state)-\(tag)")
            }
            // An open demo sheet can defer AppKit termination indefinitely after both
            // captures. This isolated fixture has no account or persistent session.
            if state == "chooser" { exit(0) }
            NSApp.terminate(nil)
        }
    }

    static func demoPasskey(_ item: VaultItem) -> VaultPasskey { VaultDemo.passkey(item) }

    private static func pause(_ seconds: Double) async {
        try? await Task.sleep(for: .seconds(seconds))
    }

    /// Draws the window offscreen, so it also works while the display sleeps. Behind-window blur has
    /// nothing to sample offscreen, so the frosted sidebar shows as its tint over the window background.
    private static func capture(_ window: NSWindow, _ directory: URL, _ name: String) {
        guard let view = window.contentView?.superview ?? window.contentView,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { print("Capture failed: \(name)"); exit(1) }
        view.cacheDisplay(in: view.bounds, to: rep)
        guard let data = rep.representation(using: .png, properties: [:]) else { exit(1) }
        if ProcessInfo.processInfo.environment["VAULT_UI_SNAPSHOTS"] == "-" {
            print("VAULT_SNAPSHOT|\(name)|\(data.base64EncodedString())")
        } else {
            do { try data.write(to: directory.appendingPathComponent("\(name).png")) }
            catch { print("Capture write failed: \(name)"); exit(1) }
        }
    }
}
#endif

#if DEBUG
/// Models the system parent consuming preferredContentSize, without measuring or
/// repairing the fixture view at capture time.
@MainActor private final class ProviderFixtureContainer: NSViewController {
    init(content: MacProviderView) {
        super.init(nibName: nil, bundle: nil)
        view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 100))
        let child = ContentSizedHostingController(content: content)
        addChild(child)
        child.view.frame = view.bounds
        child.view.autoresizingMask = [.width, .height]
        view.addSubview(child.view)
    }
    required init?(coder: NSCoder) { fatalError() }
    override func preferredContentSizeDidChange(for child: NSViewController) {
        super.preferredContentSizeDidChange(for: child)
        guard let window = view.window, child.preferredContentSize.height > 0 else { return }
        let size = child.preferredContentSize
        window.setFrame(NSRect(x: window.frame.minX, y: window.frame.maxY - size.height,
                               width: size.width, height: size.height), display: true)
    }
}

#endif

#if DEBUG
/// A public stand-in for Conn's browser window in placement captures: a toolbar and a page. No real site.
private struct ConnBrowserStandIn: View {
    static let toolbar: CGFloat = 52
    let host: String

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Spacer().frame(width: 70)
                Text(verbatim: host).font(.system(size: 13)).foregroundStyle(.secondary)
                    .padding(.horizontal, 14).frame(height: 28).frame(maxWidth: 420)
                    .background(Color.primary.opacity(0.08), in: Capsule())
                Spacer()
            }
            .frame(height: Self.toolbar).background(Color.primary.opacity(0.05))
            VStack(alignment: .leading, spacing: 16) {
                RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.12)).frame(width: 220, height: 22)
                RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.07)).frame(width: 520, height: 14)
                RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.07)).frame(width: 440, height: 14)
                RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.06)).frame(width: 360, height: 180)
                Spacer()
            }
            .padding(40).frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .textBackgroundColor))
        }
    }
}
#endif

#if DEBUG
/// The menu bar icon hollow, partly filled, full and dimmed.
private struct MenuBarIconSheet: View {
    private let states: [(String, Double?, Bool)] = [("Idle", nil, false), ("25%", 0.25, false), ("50%", 0.5, false),
                                                     ("75%", 0.75, false), ("100%", 1, false), ("Locked", nil, true)]
    var body: some View {
        HStack(spacing: 20) {
            ForEach(states, id: \.0) { name, fraction, locked in
                let image = Image(nsImage: VaultMenuBarIcon.image(graceFraction: fraction)).renderingMode(.template)
                VStack(spacing: 12) {
                    image.frame(width: VaultMenuBarController.itemWidth, height: 24)
                    image.resizable().frame(width: 80, height: 80)
                    Text(name).font(.kitDetail).foregroundStyle(.secondary)
                }
                .opacity(locked ? 0.35 : 1)
            }
        }
        .padding(20)
        .background(Color.kitContent)
    }
}
#endif
