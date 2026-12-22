import Foundation
import Observation

/// A reveal belongs to one visible field and one request. Clearing invalidates
/// in-flight work as well as dropping the displayed plaintext.
@MainActor @Observable final class SSHPrivateKeyReveal {
    private(set) var value: String?
    private(set) var loading = false
    var copied = false
    private(set) var failed = false
    private var request = UUID()

    func clear() {
        request = UUID(); value = nil; loading = false; copied = false; failed = false
    }

    func use(copy: Bool, authorized: () -> Bool, loadKey: () async throws -> String,
             copyKey: (String) -> Void) async {
        guard authorized(), !loading else { return }
        let token = UUID(); request = token; loading = true; failed = false
        defer { if request == token { loading = false } }
        do {
            let key = try await loadKey()
            guard request == token, authorized(), !Task.isCancelled else { return }
            if copy { copyKey(key); copied = true }
            else { value = key }
        } catch is CancellationError {} catch {
            if request == token { failed = true }
        }
    }
}
