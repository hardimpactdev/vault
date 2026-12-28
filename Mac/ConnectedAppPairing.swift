import Foundation
import VaultCore

struct ConnectedPairRequest: Decodable, Sendable {
    let version: Int
    let id: String
    let kind: String
    let mode: String
    let signingIdentifier: String
    let teamIdentifier: String
    let displayName: String
    let clientKind: ConnectedApp.Kind

    var valid: Bool {
        version == 1 && UUID(uuidString: id) != nil && kind == "pair" && mode == "pair" &&
        (clientKind == .app || clientKind == .server) &&
        Self.validLabel(displayName, limit: 64) &&
        LightweightPeerAuth.validClaim(team: teamIdentifier, signingID: signingIdentifier) &&
        !ConnectedApp.conn.signingIDs.contains(signingIdentifier)
    }

    static func validLabel(_ value: String, limit: Int) -> Bool {
        !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && value.utf8.count <= limit &&
        value.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) &&
            !CharacterSet.newlines.contains($0) && $0.properties.generalCategory != .format }
    }

    func registration(category: PeerCategory, binding: VaultBinding) -> ConnectedApp {
        ConnectedApp(id: UUID().uuidString, displayName: displayName, signingIdentifier: signingIdentifier,
            teamIdentifier: teamIdentifier, permittedCapabilities: [.pickLogin, .pickDatabase],
            executionPolicy: clientKind == .server ? .nativeTool : .regularGUIApp, enabled: true,
            allowedCategories: [category], clientKind: clientKind, tier: clientKind == .server ? .server : .standardPicker,
            accountBinding: binding, pairedAt: .now)
    }
}

struct PairingWindow: Sendable {
    let id = UUID()
    let deadline: ContinuousClock.Instant
    let binding: VaultBinding
    let session: UUID
}

extension ChromeFillController {
    func startPairing(_ window: PairingWindow, id: String) {
        pairing = window
        guard beginInteractive(id, operation: .pair) else { return }
        registry.presentPairing(self)
    }

    func approvePairing() {
        guard operationTask == nil, authorized, registry.pairingController === self, let requestID else { return }
        operationTask = Task {
            guard await verifyUserForCeremony(), !finished, !Task.isCancelled, let vault else {
                finish(outcome: .cancelled)
                return
            }
            vault.checkRevocation()
            guard authorized, registry.pairingController === self else { finish(outcome: .cancelled); return }
            finish(response: .init(id: requestID, status: "paired"))
        }
    }
}
