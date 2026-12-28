#if os(macOS)
import VaultCore
import AppKit

enum SafariMacTransport {
    @MainActor static func send(_ request: SafariFillRequest) async -> SafariFillResponse {
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        do {
            let path = try SafariSocket.path()
            if NSRunningApplication.runningApplications(withBundleIdentifier: "com.nckrtl.vault.mac").isEmpty {
                guard request.allowUnlock || request.action == "ping" else { return SafariFillResponse(id: request.id, status: "locked") }
                let config = NSWorkspace.OpenConfiguration()
                config.activates = false; config.hides = true; config.arguments = ["--browser-session"]
                _ = try await NSWorkspace.shared.openApplication(at: app, configuration: config)
            }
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
                let response = try VaultLocalSocket.read(SafariFillResponse.self, from: file)
                guard response.id == request.id else { throw VaultLocalSocket.Failure.untrusted }
                return response
            }.value
        } catch { return SafariFillResponse(id: request.id, status: "error", message: "Open Vault on this Mac, then try again.") }
    }
}
#endif
