import Foundation
import VaultCore

@MainActor final class SafariSessionBridge {
    static let shared = SafariSessionBridge()
    private let broker: SafariCredentialBroker = {
        let broker = SafariCredentialBroker(vault: MacVaultCoordinator.shared.vault)
        broker.unlockReason = "unlock Vault for Safari"
        broker.unlockFinished = { AccessHistory.shared.record(.safari, operation: .unlock, outcome: $0 ? .allowed : .cancelled) }
        return broker
    }()
    private let listener = LocalSocketListener()

    func start() {
        do {
            // serve owns the activity from accept through this one reply.
            try listener.serve(at: SafariSocket.path(), extensionName: "VaultSafariMac", limit: 16_384,
                               handle: handle)
        } catch { /* The extension reports connection failures without logging vault data. */ }
    }

    func stop() async {
        await listener.stop()
    }

    private func handle(_ request: SafariFillRequest) async -> LocalSocketListener.Reply<SafariFillResponse> {
        let record = AccessHistory.shared.recorder(for: .safari)
        let desktop = MacVaultCoordinator.shared
        if request.allowUnlock, !desktop.vault.isUnlocked, desktop.desktopUnlock.listeningForTouchID {
            desktop.desktopUnlock.cancel()
            while desktop.vault.busy {
                do { try await Task.sleep(for: .milliseconds(20)) }
                catch { return .init(value: .init(id: request.id, status: "cancelled")) { _ in } }
            }
        }
        let response = await broker.handle(request)
        if ["ok", "committed", "generated", "saved"].contains(response.status) { desktop.activity() }
        let protected = response.credential != nil || response.suggestions != nil || response.username != nil || response.iconData != nil
        return .init(value: response, requiring: protected ? desktop.vault : nil, itemID: response.itemID,
                     thumbnail: response.iconData != nil) { sent in
            Self.recordRelease(response, sent: sent, record: record)
        }
    }

    static func recordRelease(_ response: SafariFillResponse, sent: Bool, record: AccessHistory.Recorder) {
        guard response.status == "ok", let credential = response.credential else { return }
        record(credential.mode == "code" ? .otp : .login, sent ? .allowed : .failed)
    }
}
