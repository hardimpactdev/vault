import Foundation
import VaultCore

@MainActor final class NativePasskeySessionBridge {
    static let shared = NativePasskeySessionBridge()
    private let broker: NativePasskeyProviderBroker
    private let vault: VaultSession
    private let history: AccessHistory
    private var reported: [UUID] = []

    init(vault: VaultSession = MacVaultCoordinator.shared.vault, history: AccessHistory = .shared) {
        broker = NativePasskeyProviderBroker(vault: vault)
        self.vault = vault
        self.history = history
    }
    private let listener = LocalSocketListener()

    func start() {
        do {
            try listener.serve(at: NativePasskeyProviderSocket.path(), extensionName: "VaultMacAutoFill",
                               handle: handle)
        } catch { /* The provider handles an unavailable desktop session. */ }
    }

    func stop() async {
        await listener.stop()
    }

    private func recordOnce(_ id: UUID, _ record: AccessHistory.Recorder, _ operation: AccessOperation, _ outcome: AccessOutcome) {
        guard !reported.contains(id) else { return }
        reported.append(id)
        if reported.count > AccessHistory.limit { reported.removeFirst() }
        record(operation, outcome)
    }

    func handle(_ message: NativePasskeyMessage) async -> LocalSocketListener.Reply<NativePasskeyProviderResponse> {
        let record = history.recorder(for: .autofill)
        switch message {
        case .outcome(let id, let operation, let result):
            let outcome: AccessOutcome = switch result {
            case .allowed: .allowed
            case .failed: .failed
            case .cancelled: .cancelled
            }
            recordOnce(id, record, operation == .registration ? .passkeyCreate : .passkeySignIn, outcome)
            return .init(value: .init(id: message.id, status: "ok")) { _ in }
        case .request(let request):
            let response = await broker.handle(request)
            if response.status == "ok" { MacVaultCoordinator.shared.activity() }
            let protected = response.status == "ok" || response.status == "ready"
            return .init(value: response, requiring: protected ? vault : nil,
                         itemID: response.receipt?.reviewed?.itemID) { [weak self] sent in
                guard request.completing, let id = UUID(uuidString: request.id) else { return }
                self?.recordOnce(id, record, request.ceremony.creating ? .passkeyCreate : .passkeySignIn,
                                 sent && response.status == "ok" ? .allowed : .failed)
            }
        }
    }
}
