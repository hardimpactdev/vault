#if os(macOS)
import AppKit

/// Carries one request of the Safari extension to the broker in the Mac app.
struct SafariMacTransport: Sendable {
    /// Test seams. Production looks for the app that contains this extension.
    var isRunning: @MainActor () -> Bool
    var launch: @MainActor () async throws -> Void
    var exchange: @MainActor (SafariFillRequest) async throws -> SafariFillResponse

    @MainActor static func send(_ request: SafariFillRequest) async -> SafariFillResponse {
        await containingApp.send(request)
    }

    @MainActor func send(_ request: SafariFillRequest) async -> SafariFillResponse {
        do {
            if !isRunning() {
                guard request.startsVault else { return SafariFillResponse(id: request.id, status: "locked") }
                try await launch()
            }
            let response = try await exchange(request)
            guard response.id == request.id else { throw VaultLocalSocket.Failure.untrusted }
            return response
        } catch { return SafariFillResponse(id: request.id, status: "error", message: "Open Vault on this Mac, then try again.") }
    }

    private static var containingApp: SafariMacTransport {
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return SafariMacTransport(
            isRunning: { !NSRunningApplication.runningApplications(withBundleIdentifier: "com.nckrtl.vault.mac").isEmpty },
            launch: {
                let config = NSWorkspace.OpenConfiguration()
                config.activates = false; config.hides = true; config.arguments = ["--browser-session"]
                _ = try await NSWorkspace.shared.openApplication(at: app, configuration: config)
            },
            exchange: { request in
                let path = try SafariSocket.path()
                return try await Task.detached {
                    var connection: Int32?
                    for _ in 0..<30 {
                        do { connection = try VaultLocalSocket.connect(at: path, expectedBundle: app); break }
                        catch VaultLocalSocket.Failure.unavailable { try await Task.sleep(for: .milliseconds(100)) }
                    }
                    guard let fd = connection else { throw VaultLocalSocket.Failure.unavailable }
                    SafariSocket.setTimeout(fd)
                    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                    defer { try? file.close() }
                    try VaultLocalSocket.write(request, to: file)
                    return try VaultLocalSocket.read(SafariFillResponse.self, from: file)
                }.value
            })
    }
}
#endif
