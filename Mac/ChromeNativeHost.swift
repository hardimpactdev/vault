import AppKit
import VaultCore

// Chrome or Conn launches a signed relay. The desktop app alone owns the SDK session.
// An authenticated local socket transports selected fields, never vault keys.
@MainActor enum ChromeNativeHost {
    static let origin = "chrome-extension://bkpcobbgfbhdaphcoahmbbnkjcpaomgj/"
    static let connArgument = "--conn-bridge"
    static let appArgument = "--app-bridge"

    /// The app that started the relay. Each client may send only its own request kind.
    enum Client { case chrome, conn }

    static var client: Client? {
        switch CommandLine.arguments.dropFirst().first {
        case origin: .chrome
        case connArgument, appArgument: .conn
        default: nil
        }
    }
    static var isInvocation: Bool {
        CommandLine.arguments.dropFirst().contains { $0.hasPrefix("chrome-extension://") || $0 == connArgument || $0 == appArgument }
    }

    static func parentAudit(_ pid: pid_t) -> Data? {
        guard pid > 1, getppid() == pid else { return nil }
        guard let token = processAudit(pid), getppid() == pid else { return nil }
        return token
    }
    static func processAudit(_ pid: pid_t) -> Data? {
        var task: mach_port_t = 0
        guard task_name_for_pid(mach_task_self_, pid, &task) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, task) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard status == KERN_SUCCESS else { return nil }
        return withUnsafeBytes(of: token) { Data($0) }
    }
    static func trustedParent(_ pid: pid_t, client: Client) -> Bool {
        guard let audit = parentAudit(pid) else { return false }
        return trustedParent(audit, client: client) && parentAudit(pid) == audit
    }
    /// Conn must be its own app process, not a script-mode child of the same signed binary
    /// (`ELECTRON_RUN_AS_NODE`): a running, regular GUI app that finished launching.
    /// This raises the bar only. A process of the same user can still drive Conn
    /// (for example through its inspector), the same class as accepted finding 01.
    static func isApplicationProcess(_ pid: pid_t) -> Bool {
        guard let app = NSRunningApplication(processIdentifier: pid) else { return false }
        return app.activationPolicy == .regular && app.isFinishedLaunching && !app.isTerminated
    }
    static func trustedParent(_ audit: Data, client: Client) -> Bool {
        guard audit.count == MemoryLayout<audit_token_t>.size else { return false }
        let token = audit.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        switch client {
        case .chrome: return LightweightPeerAuth.isChrome(token)
        case .conn: return ConnectedApp.conn.verify(token) != nil
        }
    }

    /// Each signed client has its own protocol; Conn cannot send Chrome's browser requests.
    /// A filter needs an open login list, so it is never the first frame.
    static func accepts(_ frame: Data, from client: Client, first: Bool = true) -> Bool {
        guard let kind = try? JSONDecoder().decode(VaultBridgeKind.self, from: frame) else { return false }
        switch client {
        case .chrome:
            return kind.kind == nil && !(first && kind.mode == "filter") && (try? JSONDecoder().decode(ChromeFillRequest.self, from: frame))?.isValid == true
        case .conn:
            // A passkey request is checked for its shape here. Its page URL and options are
            // checked in the app, which answers a bad one with the WebAuthn error name.
            return (try? JSONDecoder().decode(VaultDatabaseRequest.self, from: frame))?.isValid == true ||
                (try? JSONDecoder().decode(VaultLoginRequest.self, from: frame))?.isValid == true ||
                (try? JSONDecoder().decode(VaultPasskeyRequest.self, from: frame))?.hasValidEnvelope == true
        }
    }

    /// Records why the last relay stopped, one word and no secrets, in the sandbox's bridge folder,
    /// so a failed browser connection can be diagnosed.
    static func note(_ reason: String) {
        #if DEBUG
        // Fixture checks read the reason where the sandbox hides the file. Before the relay
        // closes stderr this reaches the parent; afterwards it goes to /dev/null.
        FileHandle.standardError.write(Data("vault-relay: \(reason)\n".utf8))
        #endif
        guard let directory = try? URL(fileURLWithPath: VaultLocalSocket.path()).deletingLastPathComponent() else { return }
        let file = directory.appendingPathComponent("relay-status")
        let lines = ((try? String(contentsOf: file, encoding: .utf8)) ?? "").split(separator: "\n").suffix(19)
        try? (lines + ["\(Date().ISO8601Format()) \(reason)"]).joined(separator: "\n").appending("\n")
            .write(to: file, atomically: true, encoding: .utf8)
    }

    static func run() {
        let parent = getppid()
        guard let client else { note("unknown-client"); exit(1) }
        guard let audit = parentAudit(parent), trustedParent(audit, client: client),
              parentAudit(parent) == audit else { note("untrusted-parent"); exit(1) }
        note("started")
        // Reserve the browser pipe exclusively for framed replies. SDK/AppKit
        // diagnostic output must never become a native message or a log file.
        let pipe = dup(STDOUT_FILENO)
        guard pipe >= 0 else { exit(1) }
        let sink = open("/dev/null", O_WRONLY)
        guard sink >= 0 else { exit(1) }
        dup2(sink, STDOUT_FILENO); dup2(sink, STDERR_FILENO); close(sink)
        let application = NSApplication.shared
        application.setActivationPolicy(.accessory)
        let output = FileHandle(fileDescriptor: pipe, closeOnDealloc: true)
        Task {
            do {
                var first = try await Task.detached { try ChromeFraming.read(from: .standardInput) }.value
                defer { first.resetBytes(in: first.indices) }
                guard parentAudit(parent) == audit, accepts(first, from: client) else {
                    note("rejected-request"); throw VaultLocalSocket.Failure.untrusted
                }
                var connection: Int32?
                do { connection = try VaultLocalSocket.connect() }
                catch VaultLocalSocket.Failure.unavailable {
                    let config = NSWorkspace.OpenConfiguration()
                    config.activates = false; config.hides = false; config.arguments = ["--browser-session"]
                    _ = try await NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: config)
                    for _ in 0..<50 {
                        if let fd = try? VaultLocalSocket.connect() { connection = fd; break }
                        try await Task.sleep(for: .milliseconds(100))
                    }
                }
                guard let fd = connection else { note("app-unavailable"); throw VaultLocalSocket.Failure.unavailable }
                note("connected")
                let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                let socketOutput = FileHandle(fileDescriptor: dup(fd), closeOnDealloc: true)
                // Private Vault-to-Vault prelude. Only the signed relay supplies
                // the token. No byte of the client's first frame is part of it.
                guard parentAudit(parent) == audit else { throw VaultLocalSocket.Failure.untrusted }
                try ChromeFraming.write(audit, to: socketOutput)
                try ChromeFraming.write(first, to: socketOutput)
                Task.detached {
                    do {
                        while true {
                            var next = try ChromeFraming.read(from: .standardInput)
                            defer { next.resetBytes(in: next.indices) }
                            guard client == .chrome, await parentAudit(parent) == audit,
                                  await accepts(next, from: client, first: false) else { throw VaultLocalSocket.Failure.untrusted }
                            try ChromeFraming.write(next, to: socketOutput)
                        }
                    } catch { shutdown(fd, SHUT_RDWR) }
                }
                Task.detached {
                    do {
                        while true {
                            var reply = try ChromeFraming.read(from: input, maxSize: ChromeFraming.limit)
                            defer { reply.resetBytes(in: reply.indices) }
                            try ChromeFraming.write(reply, to: output)
                        }
                    } catch { exit(0) }
                }
            } catch {
                note("failed: \(error)")
                // No SDK or Keychain access in the relay. A stale/mismatched app
                // must be reopened; never fall back to a second unlocked vault.
                try? output.close(); NSApp.terminate(nil)
            }
        }
        application.run()
    }

}
