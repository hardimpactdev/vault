import AppKit
import Foundation
import Darwin

// A transport-only executable. No SDK, Keychain, credential cache or GUI session.
@main enum VaultChromeBridge {
    static let origin = "chrome-extension://bkpcobbgfbhdaphcoahmbbnkjcpaomgj/"
    static func audit(_ parent: pid_t) -> Data? {
        guard parent > 1, getppid() == parent else { return nil }
        var task: mach_port_t = 0
        guard task_name_for_pid(mach_task_self_, parent, &task) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, task) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count) }
        }
        guard result == KERN_SUCCESS, getppid() == parent else { return nil }
        return withUnsafeBytes(of: token) { Data($0) }
    }
    static func trusted(_ audit: Data) -> Bool {
        guard audit.count == MemoryLayout<audit_token_t>.size else { return false }
        return audit.withUnsafeBytes { LightweightPeerAuth.isChrome($0.loadUnaligned(as: audit_token_t.self)) }
    }
    /// Debug builds only: a VM checkout's unpacked extension has another ID.
    /// Chrome's signature requirement still applies to the caller.
    static var extensionOrigin: String {
        #if DEBUG
        if let debug = ProcessInfo.processInfo.environment["VAULT_DEBUG_EXTENSION_ORIGIN"],
           debug.hasPrefix("chrome-extension://") { return debug }
        #endif
        return origin
    }
    static func diagnostic(_ stage: String) { try? FileHandle.standardError.write(contentsOf: Data("Vault Chrome bridge: \(stage)\n".utf8)) }
    #if DEBUG
    /// Fixed, metadata-free diagnostic. No stdin, credentials, Chrome requests
    /// or app launch. The listener still checks the helper's actual audit token.
    static func probe(path: String, app: URL) throws {
        alarm(8)
        let fd = try VaultLocalSocket.connect(at: path, expectedBundle: app)
        let socket = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        diagnostic("connected")
        let id = UUID().uuidString
        let ping: [String: Any] = ["version": 1, "id": id, "mode": "ping",
                                  "url": "https://example.invalid", "choose": false]
        try ChromeFraming.write(JSONSerialization.data(withJSONObject: ping), to: socket)
        let reply = try ChromeFraming.read(from: socket)
        guard let message = try JSONSerialization.jsonObject(with: reply) as? [String: Any],
              message["id"] as? String == id, message["status"] as? String == "ready" else {
            throw VaultLocalSocket.Failure.untrusted
        }
        try ChromeFraming.write(reply, to: .standardOutput)
    }
    #endif

    @MainActor static func main() {
        #if DEBUG
        if CommandLine.arguments.count == 4, CommandLine.arguments[1] == "--probe-bundled-listener" {
            do {
                try probe(path: CommandLine.arguments[2], app: URL(fileURLWithPath: CommandLine.arguments[3]))
                exit(0)
            } catch { exit(1) }
        }
        #endif
        let parent = getppid()
        guard CommandLine.arguments.dropFirst().first == extensionOrigin,
              let token = audit(parent), trusted(token), audit(parent) == token else { diagnostic("untrusted-parent"); exit(1) }
        // Keep stdout exclusively for native messages, and bound abandoned hosts.
        let output = FileHandle(fileDescriptor: dup(STDOUT_FILENO), closeOnDealloc: true)
        let sink = open("/dev/null", O_WRONLY); guard sink >= 0 else { exit(1) }
        dup2(sink, STDOUT_FILENO); close(sink); alarm(130)
        let app = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        Task {
            var requestID: String?
            do {
                var first = try await Task.detached { try ChromeFraming.read(from: .standardInput) }.value
                defer { first.resetBytes(in: first.indices) }
                guard audit(parent) == token,
                      let request = try JSONSerialization.jsonObject(with: first) as? [String: Any],
                      request["kind"] == nil, request["version"] as? Int == 1,
                      let id = request["id"] as? String, UUID(uuidString: id) != nil else { throw VaultLocalSocket.Failure.untrusted }
                requestID = id
                var path = FileManager.default.homeDirectoryForCurrentUser
                    .appendingPathComponent("Library/Containers/com.nckrtl.vault.mac/Data/.vault-bridge/s").path
                #if DEBUG
                if ProcessInfo.processInfo.environment["VAULT_BRIDGE_DEMO"] == "1" {
                    // Match the containing sandboxed fixture app's temporary directory.
                    path = FileManager.default.homeDirectoryForCurrentUser
                        .appendingPathComponent("Library/Containers/com.nckrtl.vault.mac/Data/tmp/vault-demo-bridge-socket").path
                }
                #endif
                var connection: Int32?
                do { connection = try VaultLocalSocket.connect(at: path, expectedBundle: app) }
                catch VaultLocalSocket.Failure.unavailable {
                    let config = NSWorkspace.OpenConfiguration()
                    config.activates = false; config.hides = true; config.arguments = ["--browser-session"]
                    #if DEBUG
                    if ProcessInfo.processInfo.environment["VAULT_BRIDGE_DEMO"] == "1" { config.environment = ["VAULT_UI_DEMO": "1", "VAULT_BRIDGE_DEMO": "1"] }
                    #endif
                    _ = try await NSWorkspace.shared.openApplication(at: app, configuration: config)
                    for _ in 0..<100 {
                        if let fd = try? VaultLocalSocket.connect(at: path, expectedBundle: app) { connection = fd; break }
                        try await Task.sleep(for: .milliseconds(100))
                    }
                }
                guard let fd = connection else { throw VaultLocalSocket.Failure.unavailable }
                var timeout = timeval(tv_sec: 125, tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
                let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                let writer = FileHandle(fileDescriptor: dup(fd), closeOnDealloc: true)
                try ChromeFraming.write(first, to: writer)
                Task.detached {
                    do {
                        while true {
                            var frame = try ChromeFraming.read(from: .standardInput)
                            defer { frame.resetBytes(in: frame.indices) }
                            guard audit(parent) == token else { throw VaultLocalSocket.Failure.untrusted }
                            try ChromeFraming.write(frame, to: writer)
                        }
                    } catch { shutdown(fd, SHUT_RDWR) }
                }
                Task.detached {
                    do {
                        while true {
                            var reply = try ChromeFraming.read(from: input)
                            defer { reply.resetBytes(in: reply.indices) }
                            try ChromeFraming.write(reply, to: output)
                        }
                    }
                    catch { exit(0) }
                }
            } catch {
                diagnostic("listener-unavailable")
                if let requestID {
                    let message = (error as? VaultLocalSocket.Failure) == .untrusted
                        ? "Vault was updated. Quit and reopen the installed Mac app, then try again."
                        : "Vault's browser listener is unavailable. Open the Mac app and try again."
                    try? VaultLocalSocket.write(["id": requestID, "status": "transport-error", "message": message], to: output)
                }
                exit(1)
            }
        }
        RunLoop.main.run()
    }
}
