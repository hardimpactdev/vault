import AppKit
import BitwardenSdk
import XCTest
@testable import Vault
@testable import VaultCore

/// Stands in for the native queue: made-up requests in, recorded answers out.
@MainActor final class FakeSSHBridge: SSHAgentBridge {
    var queue: [NativeSSHAgent.Request] = []
    private var open: Set<UInt64> = []
    private(set) var answers: [String] = []

    func add(_ request: NativeSSHAgent.Request) { queue.append(request); open.insert(request.id) }
    func expect(_ request: NativeSSHAgent.Request) { open.insert(request.id) }
    func disconnect(_ id: UInt64) { open.remove(id) }
    func stop() { open = [] }
    func lock() { queue = []; open = [] }
    func replace(_ keys: [VaultSSHKeyMaterial]) throws -> Int { 0 }
    func poll() -> NativeSSHAgent.Request? { queue.isEmpty ? nil : queue.removeFirst() }
    func pending(_ id: UInt64) -> Bool { open.contains(id) }
    func respond(_ id: UInt64, allow: Bool) -> Bool {
        guard open.remove(id) != nil else { return false }
        answers.append("\(id) \(allow ? "signed" : "denied")")
        return true
    }
}

/// The production agent on a public vault, with a clock that the test moves.
@MainActor final class SSHGraceFixture {
    static let key = "public-key", otherKey = "public-other-key"
    static let appleSSH = AccessRequester.Signer(teamID: "", signingIdentifier: "com.apple.ssh")
    let vault: VaultSession
    let agent = MacSSHAgent()
    let panel = AccessRequestPanel()
    let bridge = FakeSSHBridge()
    let activity = ActivityCounter()
    let coordinator: MacVaultCoordinator
    var clock = ContinuousClock.now
    var client = SSHGraceFixture.client()
    var prompts: [AccessRequestPanel.Request] = []
    /// Answers each Touch ID panel at once. Off, the test answers it.
    var approves = true
    private var nextID: UInt64 = 0

    static func client(_ name: String = "Ghostty", host: String? = nil, signer: AccessRequester.Signer? = appleSSH) -> AccessRequester {
        AccessRequester(name: name, path: "/Applications/\(name).app", destination: host, signer: signer)
    }

    init(vault: VaultSession) {
        self.vault = vault
        vault.isUnlocked = true
        vault.biometricEnabled = true
        func item(_ id: String) -> VaultItem {
            var item = VaultItem(id: id, name: id, username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)
            item.type = .sshKey
            return item
        }
        vault.items = [item(Self.key), item(Self.otherKey)]
        vault.prepareDemoSSHKeys([.init(id: Self.key, name: "Deploy key"), .init(id: Self.otherKey, name: "Other key")])
        agent.session = vault
        agent.history = AccessHistory(defaults: nil)
        agent.panel = panel
        agent.canAuthenticate = { _ in true }
        agent.confirm = { _, _ in true }
        agent.beginActivity = activity.begin
        coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, sshAgent: agent)
        agent.now = { [weak self] in self?.clock ?? .now }
        agent.requester = { [weak self] _ in self?.client ?? AccessRequester(name: "gone") }
        agent.socketPathProvider = { "" }
        agent.makeBridge = { [bridge] _ in bridge }
        panel.present = { [weak self] _ in
            guard let self, let request = panel.request else { return }
            prompts.append(request)
            if approves { panel.approval?.attached() }
        }
        agent.deadline = .seconds(5)
        agent.startDemo()
        loadKeys()
    }

    /// Answers the key load that every unlock starts. This vault has no SDK session to load from.
    func loadKeys() { vault.sshKeysLoaded?([]) }
    func request(_ kind: String = "sign", key: String = key, forwarded: Bool = false, remaining: UInt64? = nil) -> NativeSSHAgent.Request {
        nextID += 1
        return .init(id: nextID, kind: kind, cipher_id: kind == "sign" ? key : nil, process: "ssh", forwarding: forwarded, remaining_ms: remaining)
    }
    func ask(_ request: NativeSSHAgent.Request) async -> Bool {
        bridge.expect(request)
        return await agent.handle(request)
    }
    func ask(key: String = key, forwarded: Bool = false) async -> Bool { await ask(request(key: key, forwarded: forwarded)) }
    /// Starts a forwarded follow-up and returns once it counts down.
    func hold(_ host: String? = nil, remaining: UInt64? = nil) async -> Task<Bool, Never> {
        client.destination = host
        let request = request(forwarded: true, remaining: remaining), before = agent.waiting.count
        let answer = Task { await self.ask(request) }
        await until { self.agent.waiting.count > before }
        return answer
    }
    func pass(_ duration: Duration) { clock += duration; agent.tick() }
    @discardableResult func until(_ condition: () -> Bool) async -> Bool {
        let deadline = ContinuousClock.now + .seconds(3)
        while !condition(), ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(5)) }
        return condition()
    }
}

@MainActor final class SSHGraceEngineTests: XCTestCase {
    private func make() -> SSHGraceFixture {
        let fixture = SSHGraceFixture(vault: isolatedVaultSession())
        addTeardownBlock { @MainActor in fixture.agent.stop() }
        return fixture
    }

    func testVerifiedApprovalStartsOneFixedMinute() async throws {
        let test = make()
        let first = await test.ask()
        XCTAssertTrue(first); XCTAssertEqual(test.prompts.count, 1)
        XCTAssertEqual(test.prompts[0].title, "Ghostty wants to sign with ‘Deploy key’"); XCTAssertTrue(test.prompts[0].showsGraceNote)
        let grace = try XCTUnwrap(test.agent.grace)
        XCTAssertEqual(grace.expiresAt, test.clock + .seconds(60)); XCTAssertEqual(grace.cipherID, SSHGraceFixture.key)
        XCTAssertEqual(grace.signer, SSHGraceFixture.appleSSH)
        for _ in 0..<3 {
            test.pass(.seconds(19))
            let again = await test.ask()
            XCTAssertTrue(again)
        }
        XCTAssertEqual(test.prompts.count, 1); XCTAssertTrue(test.agent.waiting.isEmpty)
        XCTAssertEqual(test.agent.grace?.expiresAt, grace.expiresAt, "A follow-up never extends the minute")
        XCTAssertEqual(test.agent.graceFraction ?? 0, 3.0 / 60, accuracy: 1e-9)
        test.pass(.seconds(3))
        XCTAssertNil(test.agent.grace)
        let late = await test.ask()
        XCTAssertTrue(late); XCTAssertEqual(test.prompts.count, 2)
        XCTAssertEqual(test.agent.history.entries.map(\.outcome), Array(repeating: .allowed, count: 5))
    }

    /// Without a tick in between, the check at the signature itself must refuse an expired grace.
    func testExpiryIsCheckedAtTheSignature() async {
        let test = make()
        _ = await test.ask()
        test.clock += .seconds(60)
        test.approves = false
        let late = Task { await test.ask() }
        await test.until { test.prompts.count == 2 }
        XCTAssertEqual(test.prompts.count, 2)
        test.panel.cancel()
        let answer = await late.value
        XCTAssertFalse(answer)
    }

    func testUnlockAndUnverifiedClientsNeverStartGrace() async {
        let test = make()
        let list = await test.ask(test.request("unlock"))
        XCTAssertTrue(list); XCTAssertNil(test.agent.grace)
        test.client.signer = nil
        for count in 1...2 {
            let allowed = await test.ask()
            XCTAssertTrue(allowed); XCTAssertEqual(test.prompts.count, count)
            XCTAssertFalse(test.prompts[count - 1].showsGraceNote); XCTAssertNil(test.agent.grace)
        }
    }

    func testAnotherKeySignerOrUnverifiedClientNeedsTouchID() async {
        let test = make()
        _ = await test.ask()
        test.client = SSHGraceFixture.client(signer: nil)
        _ = await test.ask()
        XCTAssertEqual(test.prompts.count, 2)
        XCTAssertNotNil(test.agent.grace, "A single signature for another client leaves this grace alone")
        test.client = SSHGraceFixture.client(signer: .init(teamID: "PUBLIC", signingIdentifier: "com.apple.ssh"))
        _ = await test.ask()
        XCTAssertEqual(test.prompts.count, 3)
        test.client = SSHGraceFixture.client()
        _ = await test.ask()
        XCTAssertEqual(test.prompts.count, 4, "The newest approval replaced the first one")
        _ = await test.ask(key: SSHGraceFixture.otherKey)
        XCTAssertEqual(test.prompts.count, 5)
    }

    func testForwardedFollowUpWaitsThenSigns() async {
        let test = make()
        _ = await test.ask()
        test.pass(.seconds(55))
        let answer = await test.hold("hop.example")
        XCTAssertEqual(test.prompts.count, 1); XCTAssertEqual(test.agent.waiting.first?.veto?.duration, .seconds(5))
        XCTAssertTrue(test.coordinator.isBusyForUpdate)
        test.pass(.milliseconds(4_900))
        XCTAssertEqual(test.bridge.answers.count, 1, "Nothing signs during the countdown")
        test.agent.signWaitingNow()
        let allowed = await answer.value
        XCTAssertTrue(allowed); XCTAssertFalse(test.coordinator.isBusyForUpdate)

        test.agent.endGrace(); _ = await test.ask()
        let second = await test.hold()
        test.pass(.seconds(5))
        let signed = await second.value
        XCTAssertTrue(signed); XCTAssertEqual(test.prompts.count, 2)
        test.pass(.milliseconds(50_001))
        test.client.destination = nil
        let short = await test.ask(forwarded: true)
        XCTAssertTrue(short); XCTAssertEqual(test.prompts.count, 3, "Under 5 s left needs Touch ID")
    }

    func testCountdownEndsBeforeTheNativeDeadline() async {
        let test = make()
        _ = await test.ask()
        let answer = await test.hold(remaining: 3_000)
        XCTAssertEqual(test.agent.waiting.first?.veto?.duration, .seconds(2))
        test.pass(.seconds(2))
        let allowed = await answer.value
        XCTAssertTrue(allowed)
        let tooLate = await test.ask(test.request(forwarded: true, remaining: 1_000))
        XCTAssertFalse(tooLate); XCTAssertEqual(test.prompts.count, 1)
    }

    func testBurstSignsInTurnAndCancelDeniesTheRest() async {
        let test = make()
        _ = await test.ask()
        let first = await test.hold()
        test.pass(.seconds(2))
        let second = await test.hold(), third = await test.hold()
        let local = await test.ask()
        XCTAssertTrue(local, "A local follow-up never waits behind a countdown")
        test.pass(.seconds(3))
        let answered = await first.value
        XCTAssertTrue(answered); XCTAssertEqual(test.agent.waiting.count, 2)
        test.agent.endGrace()
        let others = [await second.value, await third.value]
        XCTAssertEqual(others, [false, false]); XCTAssertNil(test.agent.grace); XCTAssertTrue(test.agent.waiting.isEmpty)
        XCTAssertEqual(test.bridge.answers.suffix(2).map { $0.hasSuffix("denied") }, [true, true])
        XCTAssertEqual(test.agent.history.entries.prefix(2).map(\.outcome), [.cancelled, .cancelled])
        _ = await test.ask()
        XCTAssertEqual(test.prompts.count, 2)
    }

    func testEveryRevocationDeniesWaitingRequestsAndNeedsTouchIDAgain() async {
        let changes: [(String, (SSHGraceFixture) -> Void)] = [
            ("End grace", { $0.agent.endGrace() }),
            ("lock", { $0.coordinator.lock() }),
            ("key edit", { $0.vault.items[0].sshFingerprint = "changed"; $0.agent.tick() }),
            ("key removal", { $0.vault.items.removeFirst(); $0.vault.prepareDemoSSHKeys([]); $0.agent.tick() }),
            ("authorization", { $0.vault.invalidateAuthorization(); $0.agent.tick() }),
            ("expiry", { $0.pass(.seconds(61)) }),
            ("agent stop", { $0.agent.stop() }),
        ]
        for (name, change) in changes {
            let test = make()
            _ = await test.ask()
            let answer = await test.hold()
            change(test)
            let allowed = await answer.value
            XCTAssertFalse(allowed, name); XCTAssertNil(test.agent.grace, name); XCTAssertTrue(test.agent.waiting.isEmpty, name)
            XCTAssertFalse(test.bridge.answers.dropFirst().contains { $0.hasSuffix("signed") }, name)
            XCTAssertEqual(test.activity.active, 0, name)
        }
    }

    /// A key can change without a tick before the user asks to sign. The signature itself must refuse.
    func testSignNowChecksTheKeyAgain() async {
        let test = make()
        _ = await test.ask()
        let answer = await test.hold()
        test.vault.items[0].sshFingerprint = "changed"
        test.agent.signWaitingNow()
        let allowed = await answer.value
        XCTAssertFalse(allowed); XCTAssertEqual(test.bridge.answers.last, "2 denied")
    }

    func testDisconnectedClientLeavesTheCountdown() async {
        let test = make()
        _ = await test.ask()
        let answer = await test.hold()
        test.bridge.disconnect(2)
        test.pass(.milliseconds(100))
        let allowed = await answer.value
        XCTAssertFalse(allowed); XCTAssertNotNil(test.agent.grace)
        XCTAssertEqual(test.bridge.answers, ["1 signed"])
    }

    func testSleepAndSessionSwitchEndGrace() async {
        let test = make()
        test.coordinator.start()
        // Both stay in this process. The screen lock notification is system-wide, so a test must not post
        // it: a real Vault would lock too. It reaches the same lock().
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            test.vault.isUnlocked = true
            test.vault.prepareDemoSSHKeys([.init(id: SSHGraceFixture.key, name: "Deploy key")])
            test.vault.items = [VaultItem(id: SSHGraceFixture.key, name: "Key", username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)]
            test.loadKeys()
            _ = await test.ask()
            XCTAssertNotNil(test.agent.grace)
            NSWorkspace.shared.notificationCenter.post(name: name, object: nil)
            let ended = await test.until { test.agent.grace == nil }
            XCTAssertTrue(ended); XCTAssertFalse(test.vault.isUnlocked); XCTAssertTrue(test.agent.recent.isEmpty)
        }
    }

    /// Requests that arrive together, through the production loop.
    func testQueueServesFollowUpsWhileOneTouchIDPanelIsOpen() async {
        let test = make()
        test.approves = false
        let requests = [test.request(), test.request(), test.request(key: SSHGraceFixture.otherKey), test.request(forwarded: true), test.request()]
        requests.forEach(test.bridge.add)
        await test.until { test.prompts.count == 1 }
        XCTAssertTrue(test.bridge.answers.isEmpty)
        test.panel.approval?.attached()
        await test.until { test.prompts.count == 2 }
        XCTAssertEqual(test.bridge.answers, ["1 signed", "2 signed", "5 signed"], "Local follow-ups pass a request for another key")
        XCTAssertTrue(test.agent.waiting.isEmpty, "A forwarded one does not, and never counts down behind the panel")
        XCTAssertEqual(test.prompts[1].title, "Ghostty wants to sign with ‘Other key’")
        test.panel.cancel()
        await test.until { test.agent.waiting.count == 1 }
        XCTAssertEqual(test.agent.waiting.map(\.request.id), [4]); XCTAssertEqual(test.bridge.answers.last, "3 denied")
        // While it counts down, the next request for another key waits for its panel.
        test.bridge.add(test.request(key: SSHGraceFixture.otherKey))
        try? await Task.sleep(for: .milliseconds(250))
        XCTAssertEqual(test.prompts.count, 2)
        test.pass(.seconds(5))
        await test.until { test.prompts.count == 3 }
        XCTAssertEqual(test.bridge.answers.last, "4 signed"); XCTAssertEqual(test.prompts.count, 3)
        test.panel.cancel()
        test.agent.endGrace()
        let idle = await test.until { test.activity.active == 0 }
        XCTAssertTrue(idle, "Nothing stays active once every request and the grace are over")
    }

    /// Through the polling loop: a countdown is open, so the queued other key cannot open its panel yet.
    func testForwardedRequestJoinsAnOpenCountdownPastAQueuedKey() async {
        let test = make()
        test.bridge.add(test.request())
        await test.until { test.agent.grace != nil }
        test.approves = false
        test.bridge.add(test.request(forwarded: true))
        await test.until { test.agent.waiting.count == 1 }
        test.bridge.add(test.request(key: SSHGraceFixture.otherKey))
        try? await Task.sleep(for: .milliseconds(250))
        XCTAssertTrue(test.bridge.queue.isEmpty); XCTAssertEqual(test.prompts.count, 1, "The other key waits for the countdown")
        test.bridge.add(test.request(forwarded: true))
        let joined = await test.until { test.agent.waiting.map(\.request.id) == [2, 4] }
        XCTAssertTrue(joined, "It joins the burst that is on screen")
        XCTAssertEqual(test.prompts.count, 1)
        test.agent.endGrace()
        XCTAssertEqual(test.bridge.answers, ["1 signed", "2 denied", "4 denied"]); XCTAssertNil(test.agent.grace)
        await test.until { test.prompts.count == 2 }
        XCTAssertEqual(test.prompts.last?.title, "Ghostty wants to sign with ‘Other key’"); XCTAssertTrue(test.bridge.pending(3))
        test.panel.approval?.attached()
        await test.until { test.bridge.answers.count == 4 }
        XCTAssertEqual(test.bridge.answers.last, "3 signed"); XCTAssertEqual(test.agent.grace?.cipherID, SSHGraceFixture.otherKey)
    }

    /// Real time: the countdown runs at 10 to 15 updates a second and stops with grace.
    func testUpdatesAreSmoothAndStopWithGrace() async {
        let test = make()
        test.agent.now = { .now }
        var ticks = 0, last = 1.0, largest = 0.0
        test.agent.onEvent = { event in
            guard case .tick = event, let fraction = test.agent.graceFraction else { return }
            ticks += 1; largest = max(largest, last - fraction); last = fraction
        }
        _ = await test.ask()
        XCTAssertEqual(test.activity.active, 1)
        try? await Task.sleep(for: .seconds(1))
        XCTAssertGreaterThanOrEqual(ticks, 9); XCTAssertLessThanOrEqual(ticks, 15)
        XCTAssertLessThan(largest, 0.02, "No visible jump")
        test.agent.endGrace()
        XCTAssertEqual(test.activity.active, 0)
        let stopped = ticks
        try? await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(ticks, stopped)
    }

    func testRecentIsHostFirstInMemoryAndClearedOnLock() async throws {
        let suite = "vault-grace-\(UUID().uuidString)", defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let test = make()
        test.agent.history = AccessHistory(defaults: defaults)
        test.client.destination = "private-host.example"
        _ = await test.ask(); _ = await test.ask()
        test.client.destination = nil
        _ = await test.ask()
        XCTAssertEqual(test.agent.recent.map(\.title), ["Ghostty", "private-host.example", "private-host.example"])
        XCTAssertEqual(test.agent.recent.map(\.detail), ["Deploy key · Apple ssh", "Deploy key · Ghostty", "Deploy key · Ghostty"])
        let stored = String(decoding: try PropertyListSerialization.data(fromPropertyList: XCTUnwrap(defaults.persistentDomain(forName: suite)), format: .xml, options: 0), as: UTF8.self)
        let entries = String(decoding: try XCTUnwrap(defaults.data(forKey: "vault.mac.accessHistory")), as: UTF8.self)
        XCTAssertTrue(entries.contains("sshSign"))
        for secret in ["private-host", "Deploy key"] { XCTAssertFalse(entries.contains(secret)); XCTAssertFalse(stored.contains(secret)) }
        let answer = await test.hold()
        test.coordinator.lock()
        _ = await answer.value
        XCTAssertTrue(test.agent.recent.isEmpty, "A late answer does not refill a cleared list")
    }

    func testSavedSwitchBelongsToTheRealAppOnly() throws {
        XCTAssertTrue(MacSSHAgent.savedSettings(testHost: false, demo: false) === UserDefaults.standard)
        XCTAssertNil(MacSSHAgent.savedSettings(testHost: false, demo: true))
        XCTAssertNil(MacSSHAgent.savedSettings(testHost: true, demo: false)); XCTAssertNil(MacSSHAgent.savedSettings())
        let suite = "vault-ssh-switch-\(UUID().uuidString)", defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let saved = MacSSHAgent(defaults: defaults)
        XCTAssertFalse(saved.enabled)
        saved.socketPathProvider = { "" }; saved.makeBridge = { _ in FakeSSHBridge() }; saved.session = isolatedVaultSession()
        saved.setEnabled(true); defer { saved.stop() }
        XCTAssertTrue(saved.isRunning); XCTAssertTrue(defaults.bool(forKey: "vault.mac.sshAgent"))
        XCTAssertTrue(MacSSHAgent(defaults: defaults).enabled, "The next launch honours it")
        saved.setEnabled(false)
        XCTAssertFalse(MacSSHAgent(defaults: defaults).enabled)
        let live = UserDefaults.standard.object(forKey: "vault.mac.sshAgent") as? Bool, demo = MacSSHAgent(defaults: nil)
        demo.socketPathProvider = { "" }; demo.makeBridge = { _ in FakeSSHBridge() }; demo.session = isolatedVaultSession()
        demo.setEnabled(true); XCTAssertTrue(demo.isRunning); demo.setEnabled(false)
        XCTAssertEqual(UserDefaults.standard.object(forKey: "vault.mac.sshAgent") as? Bool, live)
    }

    /// Apple's real ssh-add against the native bridge: one Touch ID panel, two verified signatures.
    func testRealClientSignsTwiceWithOneApproval() async throws {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        let pair = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("g-\(UUID().uuidString.prefix(8))").path
        let publicKey = FileManager.default.temporaryDirectory.appendingPathComponent("grace-\(UUID().uuidString).pub")
        try pair.publicKey.write(to: publicKey, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: publicKey) }
        let test = make()
        test.agent.stop()
        test.agent.now = { .now }
        test.agent.makeBridge = { _ in try NativeSSHAgent(path: path) }
        test.agent.requester = { AccessRequester.sshPeer(pid: $0.pid, token: $0.audit_token) }
        test.agent.startDemo()
        test.vault.sshKeysLoaded?([VaultSSHKeyMaterial(id: SSHGraceFixture.key, name: "Deploy key", privateKey: pair.privateKey)])
        for _ in 0..<2 {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add"); process.arguments = ["-T", publicKey.path]
            process.environment = ProcessInfo.processInfo.environment.merging(["SSH_AUTH_SOCK": path]) { _, new in new }
            process.standardOutput = Pipe(); process.standardError = Pipe()
            try process.run()
            let deadline = ContinuousClock.now + .seconds(10)
            while process.isRunning, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
            if process.isRunning { process.terminate(); return XCTFail("ssh-add timed out") }
            XCTAssertEqual(process.terminationStatus, 0)
        }
        XCTAssertEqual(test.prompts.count, 1)
        XCTAssertEqual(test.agent.grace?.signer.signingIdentifier, "com.apple.ssh-add")
        XCTAssertEqual(test.agent.history.entries.count, 2)
    }
}

@MainActor final class SSHGraceSurfaceTests: XCTestCase {
    private let place = (button: NSRect(x: 600, y: 750, width: 32, height: 24), visible: NSRect(x: 100, y: 50, width: 1000, height: 700))

    private func make(started: Bool = false) -> (SSHGraceFixture, VaultMenuBarController, SSHGraceSurface) {
        let test = SSHGraceFixture(vault: isolatedVaultSession())
        let menuBar = VaultMenuBarController(coordinator: test.coordinator, available: true, openDesktop: {})
        if started { menuBar.start() }
        let surface = SSHGraceSurface(agent: test.agent, menuBar: menuBar)
        let place = place
        surface.place = { place }
        addTeardownBlock { @MainActor in test.agent.stop(); surface.stop(); menuBar.stop() }
        return (test, menuBar, surface)
    }

    func testPopoverNeverTakesFocusOrRaisesVault() async throws {
        let (test, _, surface) = make()
        _ = await test.ask()
        XCTAssertNil(surface.panel, "The approval itself needs no popover")
        let front = NSWorkspace.shared.frontmostApplication, key = NSApp.keyWindow, main = NSApp.mainWindow
        let order = NSApp.orderedWindows.filter { !($0 is NSPanel) }, active = NSApp.isActive
        _ = await test.ask()
        let panel = try XCTUnwrap(surface.panel)
        XCTAssertTrue(panel.isVisible); XCTAssertEqual(panel.styleMask, [.borderless, .nonactivatingPanel])
        XCTAssertFalse(panel.canBecomeKey); XCTAssertFalse(panel.canBecomeMain); XCTAssertFalse(panel.canHide)
        panel.makeKey()
        XCTAssertFalse(panel.isKeyWindow); XCTAssertTrue(NSApp.keyWindow === key); XCTAssertTrue(NSApp.mainWindow === main)
        XCTAssertEqual(NSApp.isActive, active); XCTAssertEqual(NSWorkspace.shared.frontmostApplication, front)
        XCTAssertEqual(NSApp.orderedWindows.filter { !($0 is NSPanel) }, order)
        XCTAssertFalse(MacPopupWindow.ownsActivation)
        XCTAssertTrue(panel.contentView?.acceptsFirstMouse(for: nil) == true, "The first click reaches a button")
        XCTAssertEqual(panel.frame.width, 360); XCTAssertEqual(panel.frame.maxY, 746)
        XCTAssertEqual(surface.caretX, 180, "The caret points at the icon")
        let source = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Mac/SSHGraceSurface.swift"), encoding: .utf8)
        XCTAssertFalse(source.contains("makeKeyAndOrderFront")); XCTAssertFalse(source.contains("activate("))
    }

    func testCaretStaysClearOfTheCorners() {
        let frame = NSRect(x: 100, y: 0, width: 360, height: 130)
        XCTAssertEqual(SSHPopoverShape.caretX(pointingAt: 280, from: frame), 180)
        XCTAssertEqual(SSHPopoverShape.caretX(pointingAt: 100, from: frame), 26)
        XCTAssertEqual(SSHPopoverShape.caretX(pointingAt: 460, from: frame), 334)
        XCTAssertEqual(SSHPopoverShape.cornerRadius, 16)
    }

    func testCopyIsHostFirstWithoutRepeatingTheApp() {
        func item(_ requester: AccessRequester, _ state: SSHFollowUp.State) -> SSHFollowUp {
            SSHFollowUp(request: .init(id: 1, kind: "sign", cipher_id: "k", process: nil, forwarding: requester.forwarding),
                        requester: requester, keyName: "Deploy key", state: state)
        }
        var client = SSHGraceFixture.client(host: "github.com")
        XCTAssertEqual(item(client, .waiting).title, "github.com")
        XCTAssertEqual(item(client, .waiting).subtitle, "Vault · Deploy key · Ghostty"); XCTAssertNil(item(client, .waiting).note)
        XCTAssertEqual(item(client, .signed).subtitle, "Signed · Vault · Deploy key · Ghostty")
        client.destination = nil
        XCTAssertEqual(item(client, .signed).title, "Ghostty")
        XCTAssertEqual(item(client, .signed).subtitle, "Signed · Vault · Deploy key · Apple ssh")
        client.name = "Apple ssh"
        XCTAssertEqual(item(client, .signed).title, "SSH signature")
        XCTAssertEqual(item(client, .signed).subtitle, "Signed · Vault · Deploy key · Apple ssh")
        client = SSHGraceFixture.client(host: "hop.example"); client.forwarding = true
        XCTAssertEqual(item(client, .waiting).title, "Forwarded SSH via hop.example")
        XCTAssertEqual(item(client, .waiting).subtitle, "Vault · Deploy key")
        XCTAssertEqual(item(client, .waiting).note, "Remote command and destination are unavailable.")
        XCTAssertEqual(item(client, .cancelled).subtitle, "Cancelled · Vault · Deploy key · Ghostty")
        client.destination = nil
        XCTAssertEqual(item(client, .waiting).title, "Forwarded SSH")
        XCTAssertEqual([60, 42, 9.2, 0.1, 0].map { SSHGrace.clock(.seconds($0)) }, ["1:00", "0:42", "0:10", "0:01", "0:00"])
    }

    func testBurstRowsGrowDownwardAndKeepTheHeader() async throws {
        let (test, menuBar, surface) = make()
        _ = await test.ask()
        let first = await test.hold("hop.example")
        let panel = try XCTUnwrap(surface.panel)
        XCTAssertTrue(menuBar.highlightsButton)
        let top = panel.frame.maxY, height = panel.frame.height, header = surface.primary?.id
        let second = await test.hold()
        await test.until { panel.frame.height > height + 30 }
        let one = panel.frame.height
        XCTAssertEqual(one - height, 26 + 12 + 0.5, accuracy: 1)
        let third = await test.hold()
        await test.until { panel.frame.height > one + 20 }
        XCTAssertEqual(panel.frame.height - one, 26, accuracy: 1)
        XCTAssertEqual(panel.frame.maxY, top); XCTAssertEqual(surface.primary?.id, header); XCTAssertEqual(surface.rows.count, 2)
        surface.agent.endGrace()
        _ = [await first.value, await second.value, await third.value]
        XCTAssertEqual(surface.primary?.id, header, "The notice keeps the request it was about")
        XCTAssertEqual(surface.items.map(\.state), [.cancelled, .cancelled, .cancelled])
        XCTAssertFalse(menuBar.highlightsButton); XCTAssertTrue(surface.closesByItself)
    }

    func testToastClosesByItselfAndPausesUnderThePointer() async throws {
        XCTAssertEqual(SSHGraceSurface.toastLifetime, .seconds(6)); XCTAssertEqual(SSHGraceSurface.noticeLifetime, .milliseconds(3600))
        let (test, _, surface) = make()
        surface.toastLifetime = .milliseconds(200); surface.noticeLifetime = .milliseconds(100)
        _ = await test.ask(); _ = await test.ask()
        surface.hover(false); surface.hover(true)
        XCTAssertFalse(surface.closesByItself)
        try await Task.sleep(for: .milliseconds(350))
        XCTAssertNotNil(surface.panel, "Paused under the pointer")
        surface.hover(false)
        let closed = await test.until { surface.panel == nil }
        XCTAssertTrue(closed); XCTAssertFalse(surface.closesByItself); XCTAssertNotNil(test.agent.grace)
        // End grace turns the toast into a notice, which the pointer does not hold.
        _ = await test.ask()
        surface.hover(true)
        test.agent.endGrace()
        XCTAssertNotNil(surface.panel)
        let ended = await test.until { surface.panel == nil }
        XCTAssertTrue(ended)
        // After a wait, the signed notice is short too.
        _ = await test.ask()
        let answer = await test.hold()
        test.pass(.seconds(5))
        _ = await answer.value
        XCTAssertEqual(surface.primary?.state, .signed); XCTAssertTrue(surface.closesByItself)
        let after = await test.until { surface.panel == nil }
        XCTAssertTrue(after)
    }

    func testToastUnderAStillPointerWaitsForItToLeave() async throws {
        let (test, _, surface) = make()
        surface.toastLifetime = .milliseconds(200)
        surface.pointer = { NSPoint(x: 616, y: 700) }
        _ = await test.ask(); _ = await test.ask()
        XCTAssertNotNil(surface.panel); XCTAssertFalse(surface.closesByItself, "Paused from the start")
        surface.hover(true)
        try await Task.sleep(for: .milliseconds(350))
        XCTAssertNotNil(surface.panel)
        surface.hover(false)
        XCTAssertTrue(surface.closesByItself)
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertNotNil(surface.panel, "The time under the pointer did not count")
        let closed = await test.until { surface.panel == nil }
        XCTAssertTrue(closed)
    }

    func testOldToastNeverClosesALaterCountdown() async throws {
        for inFlyout in [false, true] {
            let (test, menuBar, surface) = make()
            surface.toastLifetime = .milliseconds(300)
            surface.pointer = { NSPoint(x: 616, y: 700) }
            _ = await test.ask(); _ = await test.ask()
            surface.hover(false)
            let answer = await test.hold("hop.example")
            if inFlyout { menuBar.showFlyout(below: place.button, visibleFrame: place.visible) }
            try await Task.sleep(for: .milliseconds(500))
            XCTAssertEqual(test.agent.waiting.count, 1)
            XCTAssertEqual(surface.primary?.id, test.agent.waiting.first?.id, "Cancel is still there, in the flyout: \(inFlyout)")
            XCTAssertEqual(surface.primary?.state, .waiting); XCTAssertNotNil(menuBar.focalBand)
            XCTAssertEqual(surface.panel == nil, inFlyout); XCTAssertEqual(menuBar.isFlyoutVisible, inFlyout)
            test.agent.endGrace()
            let allowed = await answer.value
            XCTAssertFalse(allowed)
        }
    }

    /// Grace for one key stays visible and revocable while another key's panel is undecided.
    func testGraceStaysInReachDuringAnUnrelatedApproval() async throws {
        let (test, menuBar, surface) = make(started: true)
        surface.place = { [weak menuBar] in menuBar?.iconPlace }
        let button = try XCTUnwrap(menuBar.statusItem?.button)
        await test.until { (button.window?.frame.minY ?? 0) > 0 }
        test.panel.startsAuthentication = false; test.panel.demoFingerprint = true
        _ = await test.ask(); _ = await test.ask()
        XCTAssertNotNil(surface.panel)
        test.approves = false
        var approvalWindow: NSWindow?
        test.panel.present = { approvalWindow = $0; MacPopupWindow.present($0) }
        let front = NSWorkspace.shared.frontmostApplication, main = NSApp.mainWindow
        let order = NSApp.orderedWindows.filter { !($0 is NSPanel) }
        let other = Task { await test.ask(key: SSHGraceFixture.otherKey) }
        await test.until { approvalWindow != nil }
        let approval = try XCTUnwrap(test.panel.approval)
        XCTAssertNil(surface.panel, "Opening the panel closes the popover")

        test.client.destination = "next.example"
        let local = await test.ask()
        XCTAssertTrue(local); XCTAssertEqual(surface.primary?.title, "next.example")
        XCTAssertNotNil(surface.panel, "A new signature shows beside the open panel")
        button.performClick(nil)
        XCTAssertTrue(menuBar.isFlyoutVisible); XCTAssertNil(surface.panel); XCTAssertTrue(menuBar.showsGraceChip)
        let again = await test.ask()
        XCTAssertTrue(again); test.agent.tick()
        XCTAssertTrue(menuBar.isFlyoutVisible, "Later events leave it open"); XCTAssertNil(surface.panel)
        XCTAssertEqual(test.agent.recent.first?.title, "next.example")

        // A real click on the time in the flyout's header.
        let flyout = try XCTUnwrap(menuBar.panel)
        try await Task.sleep(for: .milliseconds(50))
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
            flyout.sendEvent(try XCTUnwrap(NSEvent.mouseEvent(with: type, location: NSPoint(x: 107, y: flyout.frame.height - 27),
                modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: flyout.windowNumber, context: nil,
                eventNumber: 1, clickCount: 1, pressure: type == .leftMouseDown ? 1 : 0)))
        }
        let revoked = await test.until { test.agent.grace == nil }
        XCTAssertTrue(revoked); XCTAssertNil(approval.result, "The other key is still undecided"); XCTAssertTrue(test.panel.approval === approval)
        let reused = await test.ask()
        XCTAssertFalse(reused, "The first key needs its own approval again")
        XCTAssertEqual(NSWorkspace.shared.frontmostApplication, front); XCTAssertTrue(NSApp.mainWindow === main)
        XCTAssertEqual(NSApp.orderedWindows.filter { !($0 is NSPanel) }, order, "No desktop window moved")
        menuBar.closeFlyout(.toggle)
        let returned = await test.until { approvalWindow?.isKeyWindow == true }
        XCTAssertTrue(returned, "The open panel has the keyboard again")
        approval.attached()
        let allowed = await other.value
        XCTAssertTrue(allowed); XCTAssertEqual(test.agent.grace?.cipherID, SSHGraceFixture.otherKey)
    }

    /// Real mouse events through AppKit's own first-click rules, in a panel that is never key.
    func testButtonsTakeAClickWithoutFocus() async throws {
        for (x, signs) in [(CGFloat(302), true), (215, false)] {
            let (test, _, surface) = make()
            _ = await test.ask()
            let answer = await test.hold("hop.example")
            let panel = try XCTUnwrap(surface.panel)
            try await Task.sleep(for: .milliseconds(50))
            for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                // The buttons' centre: 12 pt of padding and half of 28 pt from the bottom.
                panel.sendEvent(try XCTUnwrap(NSEvent.mouseEvent(with: type, location: NSPoint(x: x, y: 26), modifierFlags: [],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber, context: nil,
                    eventNumber: 1, clickCount: 1, pressure: type == .leftMouseDown ? 1 : 0)))
            }
            let clicked = await test.until { test.agent.waiting.isEmpty }
            XCTAssertTrue(clicked); XCTAssertFalse(panel.isKeyWindow)
            if !clicked { test.agent.endGrace() }
            let allowed = await answer.value
            XCTAssertEqual(allowed, signs); XCTAssertEqual(test.agent.grace != nil, signs)
        }
    }

    func testFlyoutAndPopoverAreNeverOpenTogether() async throws {
        let (test, menuBar, surface) = make()
        _ = await test.ask()
        let answer = await test.hold()
        XCTAssertNotNil(surface.panel); XCTAssertNotNil(menuBar.focalBand)
        menuBar.showFlyout(below: place.button, visibleFrame: place.visible)
        XCTAssertNil(surface.panel); XCTAssertNotNil(menuBar.focalBand); XCTAssertTrue(menuBar.showsGraceChip)
        XCTAssertEqual(surface.items.count, 1); XCTAssertEqual(test.agent.waiting.count, 1, "Moving it does not answer it")
        menuBar.closeFlyout(.toggle)
        XCTAssertNotNil(surface.panel, "Still waiting, so the popover is back")
        menuBar.showFlyout(below: place.button, visibleFrame: place.visible)
        test.agent.signWaitingNow()
        _ = await answer.value
        XCTAssertNil(menuBar.focalBand); XCTAssertNil(surface.panel)
        _ = await test.ask()
        XCTAssertNil(surface.panel, "The open flyout lists it instead"); XCTAssertEqual(test.agent.recent.count, 3)
        menuBar.closeFlyout(.toggle)
        XCTAssertNil(surface.panel, "Nothing waits, so nothing comes back")
    }

    func testTouchIDPanelClosesTheFlyoutAndThePopover() async {
        let (test, menuBar, surface) = make()
        _ = await test.ask(); _ = await test.ask()
        XCTAssertNotNil(surface.panel)
        test.approves = false
        let other = Task { await test.ask(key: SSHGraceFixture.otherKey) }
        await test.until { test.prompts.count == 2 }
        XCTAssertNil(surface.panel)
        test.panel.cancel(); _ = await other.value
        XCTAssertNil(surface.panel)
        var dismissals: [VaultMenuBarController.Dismissal] = []
        menuBar.flyoutDismissed = { dismissals.append($0) }
        menuBar.showFlyout(below: place.button, visibleFrame: place.visible)
        let again = Task { await test.ask(key: SSHGraceFixture.otherKey) }
        await test.until { test.prompts.count == 3 }
        XCTAssertFalse(menuBar.isFlyoutVisible); XCTAssertEqual(dismissals, [.approval])
        test.panel.cancel(); _ = await again.value
    }

    func testIconDrainsAtAFixedWidthAndEveryEndIsIdle() async throws {
        for (name, end) in [("End grace", { $0.agent.endGrace() }), ("expiry", { $0.pass(.seconds(60)) }),
                            ("lock", { $0.coordinator.lock() })] as [(String, (SSHGraceFixture) -> Void)] {
            let (test, menuBar, surface) = make(started: true)
            let item = try XCTUnwrap(menuBar.statusItem), button = try XCTUnwrap(item.button)
            XCTAssertTrue(button.image === VaultMenuBarIcon.idle)
            _ = await test.ask()
            XCTAssertEqual(menuBar.graceFraction, 1)
            for left in [45.0, 30, 15] {
                let before = button.image
                test.pass(.seconds(15))
                XCTAssertEqual(menuBar.graceFraction ?? 0, left / 60, accuracy: 1e-9)
                XCTAssertFalse(button.image === before); XCTAssertEqual(item.length, 32); XCTAssertEqual(button.title, "")
            }
            let answer = await test.hold()
            XCTAssertNotNil(surface.panel)
            end(test)
            _ = await answer.value
            XCTAssertNil(menuBar.graceFraction, name); XCTAssertTrue(button.image === VaultMenuBarIcon.idle, name)
            XCTAssertFalse(menuBar.showsGraceChip, name); XCTAssertEqual(test.activity.active, 0, name)
            if name == "lock" { XCTAssertNil(surface.panel); XCTAssertFalse(surface.closesByItself); XCTAssertTrue(surface.items.isEmpty) }
        }
    }
}
