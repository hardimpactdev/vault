import XCTest
@testable import Vault

final class AccessRequesterTests: XCTestCase {
    private func record(_ pid: pid_t, _ path: String, _ arguments: [String]? = nil) -> ProcessTable.Record {
        ProcessTable.Record(pid: pid, name: URL(fileURLWithPath: path).lastPathComponent, path: path, arguments: arguments)
    }

    @MainActor func testForwardedAttributionNamesOnlyLocalAppAndFirstHop() {
        var requester = AccessRequester(name: "Terminal", bundleIdentifier: "com.apple.Terminal",
            chain: ["git", "ssh"], destination: "first-hop.example", forwarding: true)
        XCTAssertEqual(MacSSHAgent.title(requester: requester, key: "Fixture key"), "Forwarded SSH wants to sign with ‘Fixture key’")
        XCTAssertEqual(MacSSHAgent.title(requester: requester, key: nil), "Forwarded SSH wants to unlock Vault")
        let detail = AccessRequestView.detail(requester)
        XCTAssertTrue(detail?.contains("Forwarded by Terminal on this Mac") == true)
        XCTAssertTrue(detail?.contains("First hop: first-hop.example") == true)
        XCTAssertTrue(detail?.contains("Remote command and destination are unavailable") == true)
        XCTAssertFalse(detail?.contains("this request only") == true, "An approval can last for a minute")
        XCTAssertFalse(detail?.contains("git › ssh") == true, "Local ancestry cannot stand in for the remote command")
        requester.guessed = true
        XCTAssertTrue(requester.detail?.contains("Local forwarding app could not be verified") == true)
        XCTAssertFalse(requester.detail?.contains("Forwarded by Terminal") == true)
    }

    func testGitOverSSHInATerminalNamesTheTerminal() throws {
        let ssh = ["ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-upload-pack 'example/vault.git'"]
        let requester = try XCTUnwrap(AccessRequester.resolve([
            record(40, "/usr/bin/ssh", ssh), record(39, "/opt/homebrew/bin/git"), record(30, "/bin/zsh"),
            record(29, "/usr/bin/login"), record(20, "/Applications/Ghostty.app/Contents/MacOS/ghostty")]))
        XCTAssertEqual(requester.path, "/Applications/Ghostty.app")
        XCTAssertEqual(requester.chain, ["git", "ssh"])
        XCTAssertEqual(requester.destination, "github.com")
        XCTAssertEqual(requester.detail, "git › ssh · github.com")
        XCTAssertNil(requester.signer)
    }

    func testHelperAppResolvesToTheOutermostApp() {
        XCTAssertEqual(AccessRequester.appBundle(of: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"),
                       "/Applications/Visual Studio Code.app")
        XCTAssertNil(AccessRequester.appBundle(of: "/usr/bin/ssh"))
        XCTAssertEqual(AccessRequester.appBundle(of: "/Applications/Ghostty.app"), "/Applications/Ghostty.app")
    }

    func testSandboxedTraceUsesShortNamesAndLaunchServices() throws {
        // Outside Vault's own children the sandbox hides paths and arguments.
        let requester = try XCTUnwrap(AccessRequester.resolve([
            ProcessTable.Record(pid: 40, name: "ssh"), ProcessTable.Record(pid: 39, name: "git"),
            ProcessTable.Record(pid: 30, name: "zsh"), ProcessTable.Record(pid: 29, name: "login"),
            ProcessTable.Record(pid: 20, name: "ghostty", bundlePath: "/Applications/Ghostty.app")]))
        XCTAssertEqual(requester.path, "/Applications/Ghostty.app")
        XCTAssertEqual(requester.detail, "git › ssh")
    }

    func testAgentChainShowsFriendlyNames() throws {
        XCTAssertEqual(AccessRequester.displayName("claude.exe"), "Claude Code")
        XCTAssertEqual(AccessRequester.displayName("claude"), "Claude Code")
        XCTAssertEqual(AccessRequester.displayName("codex"), "Codex")
        XCTAssertEqual(AccessRequester.displayName("tool.EXE"), "tool")
        XCTAssertEqual(AccessRequester.displayName(".exe"), ".exe")
        XCTAssertEqual(AccessRequester.displayName("scp"), "scp")
        let home = URL(fileURLWithPath: "/Users/public-fixture")
        let runtime = home.appendingPathComponent(".t3/headless/runtime/versions/t3-0.1.5-darwin-arm64/t3").path
        let requester = try XCTUnwrap(AccessRequester.resolve([
            record(60, "/usr/bin/ssh", ["ssh", "192.0.2.14"]), record(59, "/usr/bin/scp"),
            record(58, "/Users/public-fixture/.local/bin/claude.exe"), record(57, "/bin/zsh"),
            ProcessTable.Record(pid: 50, name: "t3", path: runtime)
        ], iconHome: home, iconApplication: { _ in nil }))
        XCTAssertEqual(requester.name, "t3")
        XCTAssertEqual(requester.chain, ["Claude Code", "scp", "ssh"])
        XCTAssertEqual(requester.detail, "Claude Code › scp › ssh · 192.0.2.14")
        let headless = try XCTUnwrap(AccessRequester.resolve([record(70, "/usr/bin/ssh"), record(69, "/opt/bin/codex")]))
        XCTAssertEqual(headless.name, "Codex")
        XCTAssertNil(headless.signer)
    }

    func testProcessWithoutAnAppNamesTheOutermostCommand() throws {
        let requester = try XCTUnwrap(AccessRequester.resolve([
            record(50, "/usr/bin/ssh", ["ssh", "-T", "build-host"]), record(49, "/bin/sh"), record(48, "/usr/local/bin/backup-agent")]))
        XCTAssertEqual(requester.name, "backup-agent")
        XCTAssertNil(requester.bundleIdentifier)
        XCTAssertEqual(requester.chain, ["ssh"])
        XCTAssertEqual(requester.destination, "build-host")
        XCTAssertNil(AccessRequester.resolve([]))
    }

    func testKnownHeadlessRuntimeUsesArtworkWithoutChangingIdentity() throws {
        let home = URL(fileURLWithPath: "/Users/public-fixture")
        let app = URL(fileURLWithPath: "/Applications/Public T3 fixture.app")
        let runtime = home.appendingPathComponent(".t3/headless/runtime/versions/t3-0.1.5-custom.20261030.8-darwin-arm64/t3").path
        let requester = try XCTUnwrap(AccessRequester.resolve([
            record(50, "/usr/bin/ssh"),
            ProcessTable.Record(pid: 48, name: "t3", path: runtime)
        ], iconHome: home, iconApplication: { id in
            XCTAssertEqual(id, "com.t3tools.t3code"); return app
        }))
        XCTAssertEqual(requester.name, "t3")
        XCTAssertEqual(requester.displayIconBundlePath, app.path)
        XCTAssertNil(requester.signer)
        XCTAssertNil(requester.bundleIdentifier)
        XCTAssertEqual(requester.path, runtime)
    }

    func testUnassociatedT3NamesAndPathsNeverBorrowDesktopArtwork() throws {
        let home = URL(fileURLWithPath: "/Users/public-fixture")
        let app = URL(fileURLWithPath: "/Applications/Public T3 fixture.app")
        let stem = ".t3/headless/runtime/versions/t3-0.1.5-darwin-arm64/t3"
        let invalid: [String?] = [nil, "/usr/local/bin/t3", "/tmp/t3", "/Users/other/" + stem,
            home.path + "/.t3-other/" + stem,
            home.path + "/.t3/headless/runtime/versions/not-a-release/t3",
            home.path + "/.t3/headless/runtime/versions/t3-0.1.5-linux-x64/t3",
            home.path + "/.t3/headless/runtime/versions/t3-0.1.5-darwin-arm64/../t3",
            home.path + "/" + stem + "-helper"]
        for path in invalid {
            XCTAssertNil(AccessRequester.headlessIconBundle(name: "t3", executablePath: path,
                home: home, application: { _ in XCTFail("Unassociated executable reached app lookup"); return app }))
        }
        let hidden = try XCTUnwrap(AccessRequester.resolve([ProcessTable.Record(pid: 50, name: "t3")],
            iconHome: home, iconApplication: { _ in XCTFail("Short name alone is insufficient"); return app }))
        XCTAssertNil(hidden.displayIconBundlePath); XCTAssertNil(hidden.signer)
        let path = home.path + "/" + stem
        XCTAssertNil(AccessRequester.headlessIconBundle(name: "other", executablePath: path, home: home, application: { _ in app }))
        XCTAssertNil(AccessRequester.headlessIconBundle(name: "t3", executablePath: path, home: home, application: { _ in nil }))
        XCTAssertNil(AccessRequester.headlessIconBundle(name: "t3", executablePath: path, home: home,
            application: { _ in URL(fileURLWithPath: "/tmp/not-an-app") }))
        XCTAssertNil(AccessRequester.headlessIconBundle(name: "t3", executablePath: path, home: home,
            application: { _ in URL(string: "https://public.invalid/T3.app") }))
        // A registered app URL is sufficient even if this sandbox cannot read
        // its Info.plist. The production lookup already filters by bundle ID.
        let registered = URL(fileURLWithPath: "/Applications/Public T3 Fixture.app")
        XCTAssertEqual(AccessRequester.headlessIconBundle(name: "t3", executablePath: path, home: home,
            application: { id in XCTAssertEqual(id, "com.t3tools.t3code"); return registered }), registered)
    }

    func testRunningSignedHostResolvesFromItsKernelAuditToken() async throws {
        var audit = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &audit) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        XCTAssertEqual(result, KERN_SUCCESS)
        let token = withUnsafeBytes(of: audit) { Data($0) }
        let verified = await Task.detached { AccessRequester.verifiedSigner(token) }.value
        let signer = try XCTUnwrap(verified)
        XCTAssertEqual(signer.signingIdentifier, Bundle.main.bundleIdentifier)
        XCTAssertEqual(signer.teamID, "9SVJ4SYB9B")
    }

    func testPeerAuditPIDRequiredBeforeTracingAndOnlySignatureNamesPeer() {
        var token = Array(repeating: UInt8(0), count: 32)
        token[20] = 42
        for invalid in [nil, [1], token] as [[UInt8]?] {
            let peer = AccessRequester.sshPeer(pid: 41, token: invalid,
                verify: { _ in XCTFail(); return nil }, tracePeer: { _ in XCTFail(); return nil })
            XCTAssertNil(peer.signer)
        }
        let spoof = AccessRequester(name: "Trusted", bundleIdentifier: "fake.app")
        let unsigned = AccessRequester.sshPeer(pid: 42, token: token, verify: { _ in nil }, tracePeer: { _ in spoof })
        XCTAssertNil(unsigned.bundleIdentifier)
        XCTAssertTrue(unsigned.name.contains("unverified"))
        let signed = AccessRequester.sshPeer(pid: 42, token: token, verify: {
            XCTAssertEqual($0, Data(token))
            return .init(teamID: "TEAM", signingIdentifier: "signed.client")
        }, tracePeer: { _ in spoof })
        XCTAssertEqual(signed.name, "signed.client")
        XCTAssertEqual(signed.signer?.teamID, "TEAM")
        XCTAssertNil(AccessRequester.verifiedSigner(Data(token)))
    }

    @MainActor func testAppleSSHSeparatesVerifiedPeerFromSourceApp() throws {
        let apple = try XCTUnwrap(AccessRequester.Signer.validated(identifier: "com.apple.ssh", team: "",
                                                                  platform: 27, appleAnchor: { true }))
        XCTAssertTrue(apple.isApplePlatform)
        XCTAssertNil(AccessRequester.Signer.validated(identifier: "com.apple.ssh", team: nil, platform: 27) { false })
        XCTAssertNil(AccessRequester.Signer.validated(identifier: "com.apple.ssh", team: nil, platform: 0) { true })
        var token = Array(repeating: UInt8(0), count: 32)
        token[20] = 42
        let ssh = record(42, "/usr/bin/ssh", ["ssh", "192.0.2.16"])
        let codex = record(41, "/opt/bin/codex")
        let path = "/Users/public-fixture/Applications/Conn Server.app"
        let app = record(40, path + "/Contents/MacOS/conn-server")
        func peer(_ signer: AccessRequester.Signer?, _ records: [ProcessTable.Record]) -> AccessRequester {
            AccessRequester.sshPeer(pid: 42, token: token, verify: { _ in signer },
                                    tracePeer: { _ in AccessRequester.resolve(records) })
        }

        let source = peer(apple, [ssh, codex, app])
        XCTAssertEqual(source.name, "Conn Server")
        XCTAssertEqual(source.displayIconBundlePath, path)
        XCTAssertNotNil(source.icon)
        XCTAssertEqual(source.signer, apple)
        XCTAssertEqual(source.detail, "Apple ssh · Codex › ssh · 192.0.2.16")
        XCTAssertEqual(MacSSHAgent.title(requester: source, key: "SSH Key"), "Conn Server wants to sign with ‘SSH Key’")
        XCTAssertEqual(peer(apple, [ssh, app]).detail, "Apple ssh · 192.0.2.16")
        let headless = peer(apple, [ssh, codex])
        XCTAssertEqual(headless.name, "Apple ssh")
        XCTAssertEqual(headless.detail, source.detail)
        XCTAssertNil(headless.sourceAppName)
        XCTAssertEqual(peer(apple, []).name, "Apple ssh")
        let unsigned = peer(nil, [ssh, codex, app])
        XCTAssertEqual(unsigned.name, "An unverified SSH client")
        XCTAssertNil(unsigned.icon)
        XCTAssertEqual(unsigned.detail, "Conn Server › Codex › ssh · 192.0.2.16")
        let team = AccessRequester.Signer.validated(identifier: "com.apple.ssh", team: "TEAM", platform: 27) {
            XCTFail("Team signer must not use the platform fallback")
            return true
        }
        let signed = peer(team, [ssh, codex, app])
        XCTAssertEqual(signed.name, "com.apple.ssh")
        XCTAssertEqual(signed.detail, "Team TEAM · Conn Server › Codex › ssh · 192.0.2.16")
    }

    func testSSHHistoryReadsOldAndNewEntries() throws {
        let decoder = JSONDecoder()
        let legacy = #"{"ssh":{"_0":{"teamID":"TEAM","signingIdentifier":"signed.client"}}}"#
        XCTAssertEqual(try decoder.decode(AccessClient.self, from: Data(legacy.utf8)).requester.name, "signed.client")
        XCTAssertEqual(try decoder.decode(AccessClient.self, from: Data(#"{"ssh":{}}"#.utf8)), .ssh(nil))
        let apple = AccessRequester.Signer(teamID: "", signingIdentifier: "com.apple.ssh")
        for source in [nil, "Conn Server"] as [String?] {
            let client = AccessClient.ssh(apple, sourceAppName: source)
            let restored = try decoder.decode(AccessClient.self, from: JSONEncoder().encode(client))
            XCTAssertEqual(restored.requester.name, source ?? "Apple ssh")
            XCTAssertEqual(restored.requester.signer, apple)
        }
    }

    func testSSHDestinationSkipsOptionValues() {
        XCTAssertEqual(AccessRequester.sshDestination(["ssh", "-p", "22", "build-host"]), "build-host")
        XCTAssertEqual(AccessRequester.sshDestination(["ssh", "-T", "git@github.com"]), "github.com")
        XCTAssertEqual(AccessRequester.sshDestination(["ssh", "-oBatchMode=yes", "-vp", "2222", "user@vm", "ls"]), "vm")
        XCTAssertEqual(AccessRequester.sshDestination(["ssh", "ssh://git@example.com:7999/repo"]), "example.com")
        XCTAssertNil(AccessRequester.sshDestination(["ssh", "-V"]))
    }

    func testProcessArgumentsParseTheKernelLayout() {
        var buffer = withUnsafeBytes(of: Int32(2)) { Array($0) }
        buffer += Array("/usr/bin/ssh".utf8) + [0, 0, 0] + Array("ssh".utf8) + [0] + Array("build-host".utf8) + [0] + Array("SHELL=/bin/zsh".utf8) + [0]
        XCTAssertEqual(ProcessTable.parseArguments(buffer), ["ssh", "build-host"])
        XCTAssertNil(ProcessTable.parseArguments([1, 0]))
    }

    /// Runs inside the sandboxed test host, like the agent does: the process table must be
    /// readable there, or the request window can only guess the app in front.
    func testSandboxedHostCanTraceAChildProcess() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", "/bin/sleep 20; true"]
        try process.run()
        defer { process.terminate() }
        Thread.sleep(forTimeInterval: 0.3)
        let shell = process.processIdentifier
        let ancestry = ProcessTable.ancestry(of: shell)
        XCTAssertEqual(ancestry.first?.pid, shell)
        XCTAssertTrue(["/bin/sh", "/bin/bash"].contains(ancestry.first?.path ?? ""))
        XCTAssertEqual(ancestry.dropFirst().first?.pid, getpid())
        print("ACCESS-SPIKE ancestry:", ancestry.map { "\($0.pid) \($0.name) \($0.path ?? "-")" })
        // The test host is Vault.app, so the trace stops at Vault itself.
        let requester = try XCTUnwrap(AccessRequester.resolve(ancestry))
        XCTAssertEqual(requester.path.map { URL(fileURLWithPath: $0).pathExtension }, "app")
        // A process outside the sandbox: the parent of this test host.
        let parent = ProcessTable.info(getpid())?.parent ?? 0
        print("ACCESS-SPIKE parent:", parent, ProcessTable.executablePath(parent) ?? "path blocked",
              ProcessTable.info(parent)?.name ?? "info blocked")
        // A process outside the sandbox: sysctl still names it and its parent.
        XCTAssertEqual(ProcessTable.info(1)?.name, "launchd")
        // Launch Services names apps; a test run over ssh has no Dock to check against.
        if let dock = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.dock").first?.processIdentifier {
            print("ACCESS-SPIKE dock:", ProcessTable.executablePath(dock) ?? "path blocked",
                  ProcessTable.arguments(dock).map { "\($0.count) args" } ?? "args blocked")
            XCTAssertEqual(ProcessTable.info(dock)?.name, "Dock")
            XCTAssertEqual(AccessRequester.process(dock).bundleIdentifier, "com.apple.dock")
        }
    }
}

@MainActor final class AccessHistoryTests: XCTestCase {
    func testHistoryKeepsTheNewestFiftyWithoutHosts() throws {
        let suite = "vault-access-test-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let history = AccessHistory(defaults: defaults)
        let client = AccessClient.ssh(.init(teamID: "PUBLIC", signingIdentifier: "com.apple.Terminal"))
        for index in 0..<60 {
            history.record(client, operation: .sshUnlock, outcome: index == 59 ? .cancelled : .allowed,
                           date: Date(timeIntervalSince1970: TimeInterval(index)))
        }
        XCTAssertEqual(history.entries.count, AccessHistory.limit)
        XCTAssertEqual(history.entries.first?.outcome, .cancelled, "Newest first")
        XCTAssertEqual(history.entries.first?.detail, "SSH unlock · Cancelled")
        let stored = try XCTUnwrap(defaults.data(forKey: "vault.mac.accessHistory"))
        XCTAssertFalse(String(decoding: stored, as: UTF8.self).contains("private-host"), "Hosts are never stored")
        XCTAssertEqual(AccessHistory(defaults: defaults).entries, history.entries, "History survives a relaunch")
        let pending = history.recorder(for: .connectedApp(id: ConnectedApp.conn.id, signer: nil))
        history.clear()
        pending(.otp, .denied)
        XCTAssertTrue(history.entries.isEmpty)
        XCTAssertNil(defaults.data(forKey: "vault.mac.accessHistory"))
        history.record(.ssh(nil), operation: .sshSign, outcome: .denied)
        XCTAssertEqual(history.entries.first?.name, "An unverified SSH client")
    }

    func testLegacyEntriesPreserveIdentityAndOutcomeWithoutImportingTraceData() throws {
        let id = UUID()
        let raw = #"{"id":"\#(id)","date":5,"name":"Conn","kind":"login","outcome":"cancelled","appPath":"/Users/private/Conn.app","chain":["ssh","private-host.example"]}"#
        let entry = try JSONDecoder().decode(AccessEntry.self, from: Data(raw.utf8))
        XCTAssertEqual(entry.id, id)
        XCTAssertEqual(entry.date, Date(timeIntervalSinceReferenceDate: 5))
        XCTAssertEqual(entry.client, .connectedApp(id: ConnectedApp.conn.id, signer: nil))
        XCTAssertEqual(entry.operation, .unlock)
        XCTAssertEqual(entry.outcome, .cancelled)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(entry), as: UTF8.self).contains("private"))
        for (old, client, operation) in [
            ("safari", AccessClient.safari, AccessOperation.unlock),
            ("browser", .chrome, .unlock), ("sshSign", .ssh(nil), .sshSign),
            ("passkey", .autofill, .passkeySignIn), ("unlock", .vault, .unlock)
        ] {
            let name = client == .autofill ? "macOS passkey sheet" : "Legacy"
            let data = raw.replacingOccurrences(of: "Conn", with: name).replacingOccurrences(of: "login", with: old)
            let migrated = try JSONDecoder().decode(AccessEntry.self, from: Data(data.utf8))
            XCTAssertEqual(migrated.client, client)
            XCTAssertEqual(migrated.operation, operation)
        }
    }

    func testRetiredConnEntriesDisplayAsConnAndAreStoredOnceUnderTheCurrentID() throws {
        let suite = "vault-access-test-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let key = "vault.mac.accessHistory"
        let ids = (0..<4).map { _ in UUID() }
        let raw = #"""
        [{"id":"\#(ids[0])","date":4,"operation":"otp","outcome":"allowed","client":{"connectedApp":{"id":"com.nckrtl.conn","signer":{"teamID":"9SVJ4SYB9B","signingIdentifier":"com.nckrtl.conn"}}}},
         {"id":"\#(ids[1])","date":3,"operation":"revoke","outcome":"allowed","client":{"connectedApp":{"id":"com.nckrtl.conn"}}},
         {"id":"\#(ids[2])","date":2,"name":"Renamed","bundleIdentifier":"com.nckrtl.conn","outcome":"denied"},
         {"id":"\#(ids[3])","date":1,"operation":"login","outcome":"allowed","client":{"connectedApp":{"id":"org.example.other"}}}]
        """#
        defaults.set(Data(raw.utf8), forKey: key)
        let history = AccessHistory(defaults: defaults)
        XCTAssertEqual(history.entries.map(\.id), ids)
        XCTAssertEqual(history.entries.map(\.operation), [.otp, .revoke, .unlock, .login])
        XCTAssertEqual(history.entries.map(\.outcome), [.allowed, .allowed, .denied, .allowed])
        for entry in history.entries.prefix(3) {
            XCTAssertEqual(entry.client, .connectedApp(id: ConnectedApp.conn.id, signer: nil))
            XCTAssertEqual(entry.name, "Conn")
            XCTAssertEqual(entry.requester.bundleIdentifier, "dev.hardimpact.conn")
        }
        XCTAssertEqual(history.entries[3].client, .connectedApp(id: "org.example.other", signer: nil))
        let stored = try XCTUnwrap(defaults.data(forKey: key))
        XCTAssertFalse(String(decoding: stored, as: UTF8.self).contains("com.nckrtl.conn"))
        XCTAssertEqual(AccessHistory(defaults: defaults).entries, history.entries)
        XCTAssertEqual(defaults.data(forKey: key), stored, "A migrated history is not rewritten")
        XCTAssertEqual(AccessClient.connectedApp(id: "com.nckrtl.conn", signer: nil).requester.name, "Connected app",
                       "The retired identifier has no runtime fallback")
    }
}
