import Foundation
import Observation

/// A reveal belongs to one visible field and one request. Clearing invalidates
/// in-flight work as well as dropping the displayed plaintext.
@MainActor @Observable public final class SSHPrivateKeyReveal {
    public init() {}

    public private(set) var value: String?
    public private(set) var loading = false
    public var copied = false
    public private(set) var failed = false
    private var request = UUID()

    public func clear() {
        request = UUID(); value = nil; loading = false; copied = false; failed = false
    }

    public func use(copy: Bool, authorized: () -> Bool, loadKey: () async throws -> String,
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
