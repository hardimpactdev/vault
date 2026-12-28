import Foundation
import LightweightCodeRequirements
import os
import Security
import ServiceManagement
import XPC
import VaultCore

/// launchd owns the per-user Mach name. Its sandboxed job is this executable
/// in discovery mode, with no GUI, SDK session, database or credential relay.
/// The only state is a send right, retired with the desktop's XPC session.
enum ConnectedAppsAgent {
    static let service = VaultStorage.group + ".connected-apps"
    static let argument = "--connected-apps-agent"

    struct Discovery: Codable, Sendable {
        let version: Int
        let endpoint: XPCEndpoint?
        // The compiled Conn integration keeps its original two-field query.
        var teamIdentifier: String? = nil
        var signingIdentifier: String? = nil
    }

    // Serialize opt-in changes off the UI thread, including signing checks.
    actor Registration {
        static let shared = Registration()

        func configure(enabled: Bool) throws {
            let agent = SMAppService.agent(plistName: service + ".plist")
            if enabled {
                // Never undo a decision in System Settings.
                if agent.status == .notRegistered || agent.status == .notFound { try agent.register() }
                guard agent.status == .enabled else { throw VaultLocalSocket.Failure.unavailable }
            } else if agent.status == .enabled {
                try agent.unregister()
            }
        }
    }

    // Only the very same signed executable may publish, in either direction.
    // The signing identifier alone would also trust a different Vault build.
    static func vaultRequirement() throws -> XPCPeerRequirement {
        var code: SecCode?, binary: SecStaticCode?, info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &binary) == errSecSuccess, let binary,
              SecCodeCopySigningInformation(binary, [], &info) == errSecSuccess,
              let hash = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty
        else { throw VaultLocalSocket.Failure.untrusted }
        return .codeRequirement(try ProcessCodeRequirement.allOf {
            TeamIdentifier("9SVJ4SYB9B")
            SigningIdentifier("com.nckrtl.vault.mac")
            ConnectedApp.allowedCategories.constraint
            CodeDirectoryHash(hash)
        })
    }

    @concurrent static func publish(_ endpoint: XPCEndpoint, disconnected: @escaping @Sendable () -> Void) async throws -> XPCSession {
        let session = try XPCSession(machService: service, requirement: vaultRequirement(),
                                     cancellationHandler: { _ in disconnected() })
        do {
            try session.send(Discovery(version: 1, endpoint: endpoint)) { (result: Result<Bool, Error>) in
                guard case .success(true) = result else { session.cancel(reason: "Publication failed"); return }
            }
            return session
        } catch {
            session.cancel(reason: "Publication failed")
            throw error
        }
    }

    final class Directory: Sendable {
        private let entry = OSAllocatedUnfairLock<(UUID, XPCEndpoint)?>(initialState: nil)
        private let vault: XPCPeerRequirement
        private let clients: [ConnectedApp]
        let gate: XPCPeerRequirement

        init(clients: [ConnectedApp] = ConnectedApp.registrations) throws {
            vault = try vaultRequirement()
            self.clients = clients
            gate = try LightweightPeerAuth.discoveryGate(ConnectedApp.allowedCategories)
        }

        func accept(_ request: XPCListener.IncomingSessionRequest) -> XPCListener.IncomingSessionRequest.Decision {
            let id = UUID()
            return request.accept(incomingMessageHandler: { [self] (message: XPCReceivedMessage) -> (any Encodable)? in
                guard message.expectsReply else { return nil }
                let publisher = message.senderSatisfies(vault)
                guard let query = try? message.decode(as: Discovery.self), query.version == 1 else { return false }
                if let endpoint = query.endpoint {
                    guard publisher else { return false }
                    entry.withLock { $0 = (id, endpoint) }
                    return true
                }
                if !publisher && !clients.contains(where: { $0.senderID(message) != nil }) {
                    guard let team = query.teamIdentifier, let identifier = query.signingIdentifier,
                          LightweightPeerAuth.pairingCategory(message, team: team, signingID: identifier) != nil
                    else { return false }
                }
                return Discovery(version: 1, endpoint: entry.withLock { $0?.1 })
            }, cancellationHandler: { [self] _ in
                entry.withLock { if $0?.0 == id { $0 = nil } }
            })
        }

        var online: Bool { entry.withLock { $0 != nil } }
    }

    static func run() -> Never {
        do {
            let directory = try Directory()
            let listener = try XPCListener(service: service, requirement: directory.gate) { request in
                    directory.accept(request)
                }
            // Do not keep a second copy of Vault resident after desktop quit.
            let timer = DispatchSource.makeTimerSource()
            timer.schedule(deadline: .now() + 10, repeating: 10)
            timer.setEventHandler {
                if !directory.online { listener.cancel(); exit(0) }
            }
            timer.activate()
            withExtendedLifetime(timer) { dispatchMain() }
        } catch { exit(1) }
    }
}
