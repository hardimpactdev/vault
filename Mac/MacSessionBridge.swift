import AppKit
import Foundation
import Darwin
import VaultCore

@MainActor final class MacSessionBridge {
    static let shared = MacSessionBridge()
    private let listener = LocalSocketListener()
    private enum Peer { case chromeHelper, vaultRelay }
    // A diagnostic has its own fixed exchange. It can never enter a fill controller.
    static let probe = Data("vault-bridge-probe".utf8)
    static let ready = Data("ready".utf8)
    private var clients: [UUID: ChromeFillController] = [:]
    private var session: VaultSession?
    private var unlockSession: (@MainActor (VaultSession, String?) async -> Void)?
    private var recordActivity: @MainActor () -> Void = { MacVaultCoordinator.shared.activity() }
    private(set) var startupError: String?
    #if DEBUG
    /// Public bridge fixtures only (`VAULT_BRIDGE_DEMO=1`): adjusts each request's controller.
    static var demoConfigure: (@MainActor (ChromeFillController) -> Void)?
    #endif
    func start(vault: VaultSession? = nil,
               unlock: (@MainActor (VaultSession, String?) async -> Void)? = nil,
               activity: (@MainActor () -> Void)? = nil) {
        session = vault
        if let unlock { unlockSession = unlock }
        if let activity { recordActivity = activity }
        do { try listen(at: VaultLocalSocket.path()) }
        catch { startupError = "Chrome could not connect to this Vault session. Quit and reopen Vault." }
    }

    func listen(at path: String) throws {
        let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/VaultChromeBridge")
        try listener.start(at: path, authenticate: { fd -> Peer? in
            if VaultLocalSocket.trustedBundledPeer(fd, bundle: helper, identifier: "com.nckrtl.vault.chrome-bridge") {
                return .chromeHelper
            }
            return VaultLocalSocket.trustedVaultPeer(fd) ? .vaultRelay : nil
        }) { input, peer, activity, close in
            let apps = ConnectedAppRegistry.shared.apps
            Task {
                let context: AuthenticatedConnection
                switch peer {
                case .chromeHelper: context = .init(verifiedIdentity: .bundledChromeHelper)
                case .vaultRelay:
                    guard let header = try? await Task.detached(operation: {
                        try ChromeFraming.read(from: input, maxSize: MemoryLayout<audit_token_t>.size)
                    }).value else { close(); return }
                    if header == Self.probe {
                        try? ChromeFraming.write(Self.ready, to: input)
                        close(); return
                    }
                    guard let relay = AuthenticatedConnection.authenticateRelay(header, fd: input.fileDescriptor, apps: apps)
                    else { close(); return }
                    context = relay
                }
                self.accept(input, context: context, activity: activity, close: close)
            }
        }
        startupError = nil
    }

    #if DEBUG
    func listenForFixture(at path: String, vault: VaultSession) throws {
        session = vault
        try listen(at: path)
    }
    #endif

    func stop() async {
        for controller in Array(clients.values) {
            controller.finish(outcome: .cancelled)
        }
        clients.removeAll()
        await listener.stop()
    }

    private func accept(_ input: FileHandle, context: AuthenticatedConnection, activity: MacActivityAssertion, close: @escaping () -> Void) {
        let id = context.id
        let fd = fcntl(input.fileDescriptor, F_DUPFD_CLOEXEC, 0)
        guard fd >= 0 else { close(); return }
        let output = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        let controller = ChromeFillController(connection: context, input: input, output: output, vault: session ?? MacVaultCoordinator.shared.vault,
                                              unlockVault: unlockSession, noteActivity: recordActivity) { [weak self] in
            self?.clients.removeValue(forKey: id)
            close()
        }
        #if DEBUG
        Self.demoConfigure?(controller)
        #endif
        clients[id] = controller
        controller.start(activity: activity)
    }
}
