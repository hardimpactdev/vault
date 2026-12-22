#if os(macOS)
import Foundation
import Observation

@MainActor @Observable final class NativePasskeyProxy {
    private(set) var response: NativePasskeyProviderResponse?
    private(set) var checking = true
    private(set) var busy = false
    private(set) var failed = false
    let ceremony: NativePasskeyCeremony
    init(ceremony: NativePasskeyCeremony) { self.ceremony = ceremony }
    #if DEBUG
    /// Public view fixtures only; no socket, SDK session, account or signing.
    init(ceremony: NativePasskeyCeremony, fixture: NativePasskeyProviderResponse) {
        self.ceremony = ceremony; response = fixture; checking = false; failed = fixture.status == "error"
    }
    #endif
    var ready: Bool { response?.status == "ready" && !failed }
    func begin() async {
        response = await Self.send(.request(.init(ceremony: ceremony)))
        checking = false
    }
    func complete(id: UUID, selectedID: String? = nil, choice: PasskeySaveChoice? = nil) async -> NativePasskeyProviderResponse? {
        guard ready, !busy, let token = response?.token else { return nil }
        busy = true; defer { busy = false }
        let result = await Self.send(.request(.init(id: id.uuidString, ceremony: ceremony, token: token,
                                                    selectedID: selectedID, choice: choice, completing: true)))
        guard result?.status == "ok" else { failed = true; return nil }
        return result
    }
    static func report(id: UUID, operation: NativePasskeyMessage.Operation, result: NativePasskeyMessage.Outcome) async {
        _ = await send(.outcome(id: id, operation: operation, result: result))
    }

    private static func send(_ request: NativePasskeyMessage) async -> NativePasskeyProviderResponse? {
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        do {
            let path = try NativePasskeyProviderSocket.path()
            return try await Task.detached {
                let fd = try VaultLocalSocket.connect(at: path, expectedBundle: app)
                SafariSocket.setTimeout(fd)
                let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                defer { try? file.close() }
                try VaultLocalSocket.write(request, to: file)
                let response = try VaultLocalSocket.read(NativePasskeyProviderResponse.self, from: file)
                guard response.id == request.id else { throw VaultLocalSocket.Failure.untrusted }
                return response
            }.value
        } catch { return nil }
    }
}

#endif
